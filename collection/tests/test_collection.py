"""Tests for selection, command policies, state, and mocked collection."""

import contextlib
import errno
import gzip
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from collection import commands, database, environment
from collection.__main__ import interrupt, main
from collection.catalog import REPOSITORY, discover, select
from collection.core import (CollectionError, CommandError, Runner, Stages, manifest_entries, read_json,
                             sha256, verify_files, write_json, write_manifest)
from collection.pipeline import collect_report, export_image, run_lock
from collection.validation import OCI_LAYER, OCI_MANIFEST, inspect_archive, sha256_bytes, validate_report

CONFIG_TIME = "2026-12-18T19:00:00Z"
CHECK_TIME = datetime(2026, 12, 18, 20, tzinfo=timezone.utc)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


def archive_fixture(archive, tag, *, legacy=False, changed_blob=False, wrong_diff_id=False):
    contents = b"sample layer"
    diff_id = sha256_bytes(contents if not wrong_diff_id else b"different contents")
    layer = gzip.compress(contents, mtime=0)
    layer_digest = sha256_bytes(layer)
    config = json.dumps({"os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": [diff_id]}}).encode()
    config_digest = sha256_bytes(config)
    config_name = "blobs/sha256/" + config_digest.split(":")[1]
    layer_name = "blobs/sha256/" + layer_digest.split(":")[1]
    manifest = json.dumps([{"Config": config_name, "RepoTags": [tag], "Layers": [layer_name]}]).encode()
    oci_manifest = json.dumps({
        "schemaVersion": 2, "mediaType": OCI_MANIFEST, "config": {"digest": config_digest, "size": len(config)},
        "layers": [{"digest": layer_digest, "size": len(layer), "mediaType": f"{OCI_LAYER}+gzip"}],
    }).encode()
    manifest_digest = sha256_bytes(oci_manifest)
    entries = [("manifest.json", manifest), (config_name, config),
               (layer_name, b"\0" + layer[1:] if changed_blob else layer)]
    if not legacy:
        index = {"manifests": [{"digest": manifest_digest, "size": len(oci_manifest), "mediaType": OCI_MANIFEST}]}
        entries.extend([("index.json", json.dumps(index).encode()),
                        ("blobs/sha256/" + manifest_digest.split(":")[1], oci_manifest)])
    with tarfile.open(archive, "w") as tar:
        for name, payload in entries:
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
    image = {"Id": manifest_digest, "RepoTags": [tag], "Os": "linux", "Architecture": "amd64",
             "Size": archive.stat().st_size, "RootFS": {"Layers": [diff_id]}}
    return image, config_digest


def report_fixture(tool, archive, digest):
    source = {"userInput": str(archive), "imageID": digest}
    if tool == "trivy":
        return {"SchemaVersion": 2, "ArtifactName": str(archive), "ArtifactType": "container_image",
                "Metadata": {"ImageID": digest}, "Trivy": {"Version": "0.77.0"},
                "Results": [{"Target": "alpine", "Type": "alpine", "Packages": [{"Name": "musl"}]}]}
    descriptor = {"name": tool, "version": commands.PILOT_SCANNERS[tool]}
    if tool == "grype":
        return {"descriptor": descriptor, "source": {"type": "image", "target": source}, "matches": []}
    return {"descriptor": descriptor, "source": {"type": "image", "metadata": source},
            "schema": {"version": "16.1.13"}, "artifacts": [{"name": "musl", "type": "apk"}]}


def pilot_fixture(root):
    trivy = {"Version": 2, "UpdatedAt": CONFIG_TIME, "NextUpdate": CONFIG_TIME, "DownloadedAt": CONFIG_TIME}
    url = "https://example.invalid/grype?checksum=sha256%3A" + "a" * 64
    imported = {"source": url, "digest": "xxh64:0123456789abcdef", "client_version": "v6.1.11"}
    (root / "metadata").mkdir(parents=True)
    write(root / "databases/trivy/db/metadata.json", json.dumps(trivy))
    write(root / "databases/trivy/db/trivy.db", "trivy database")
    write(root / "databases/grype/6/import.json", json.dumps(imported))
    write(root / "databases/grype/6/vulnerability.db", "grype database")
    names = [f"databases/{name}" for name in database.DATABASE_FILES]
    before = "metadata/database-files-before.sha256"
    status = {"schemaVersion": "v6.1.11", "built": CONFIG_TIME, "from": url, "valid": True}
    write_json(root / "metadata/grype-db-status.json", status)
    write_manifest(root, root / before, names)
    write_manifest(root, root / "SHA256SUMS", [before, "metadata/grype-db-status.json", *names])
    return status


def preflight_outputs(root):
    plugin = write(root / "buildx", "plugin")
    return {
        "docker-context-show": "default",
        "docker-context": json.dumps("unix:///test"),
        "docker-version": json.dumps({"Client": {"ApiVersion": "1.57"},
                                      "Server": {"ApiVersion": "1.57", "Os": "linux"}}),
        "builder-inspect": ("Name: default\nDriver: docker\nLast Activity: variable\nNodes:\n"
                            "Name: default\nEndpoint: default\nStatus: running\nBuildKit version: v0.35.1\n"
                            "Platforms: linux/amd64, linux/amd64/v2\n"),
        "docker-storage": "\n".join(map(json.dumps, (str(root), [["driver-type", "io.containerd.snapshotter.v1"]],
                                                   "test-daemon", str(plugin)))),
        **{f"{tool}-version": f"Version: {version}\n" for tool, version in commands.PILOT_SCANNERS.items()},
    }


class ScratchTest(unittest.TestCase):
    def setUp(self):
        approved = Path("/tmp/opencode")
        temporary = tempfile.TemporaryDirectory(dir=approved if approved.is_dir() else None)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)


class CatalogAndCommandsTest(ScratchTest):
    def test_historical_discovery_and_filters(self):
        configurations = discover()
        self.assertEqual(len(configurations), 36)
        self.assertEqual(len(select(configurations, families=["alpine"])), 12)
        self.assertEqual(len(select(configurations, families=["debian"])), 24)
        items = select(configurations, ["3.9", "3.14-rc"], ["alpine3.21"], ["alpine"])
        self.assertEqual([(item.version, item.variant) for item in items],
                         [("3.9", "alpine3.21"), ("3.14-rc", "alpine3.21")])
        with self.assertRaisesRegex(CollectionError, "Unknown version"):
            select(configurations, ["3.99"])

    def test_dry_run_does_not_create_directory_or_run_commands(self):
        output = self.root / "untouched"
        listing = io.StringIO()
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
                contextlib.redirect_stdout(listing):
            status = main(["run", "--output-dir", str(output), "--os-family", "alpine", "--dry-run"])
        self.assertEqual(status, 0)
        self.assertIn("12 configurations", listing.getvalue())
        self.assertEqual(listing.getvalue().count("downloaded/"), 12)
        self.assertFalse(output.exists())

    def test_in_repository_output_is_rejected(self):
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            status = main(["run", "--output-dir", "downloaded", "--dry-run"])
        self.assertEqual(status, 1)
        self.assertIn("outside the repository", stream.getvalue())

    def test_pilot_commands_pin_platform_archive_and_database_policy(self):
        context = self.root / "Docker inputs"
        archive = self.root / "saved image.tar"
        build = commands.build(context, self.root, "image:tag", "default")
        self.assertEqual(build[build.index("--platform") + 1], "linux/amd64")
        self.assertEqual(build[-2:], [str(context / "Dockerfile"), str(context)])
        for flag in ("--pull", "--no-cache", "--load", "--provenance=false"):
            self.assertIn(flag, build)
        self.assertEqual(commands.export("image:tag"), ["docker", "save", "--platform", "linux/amd64", "image:tag"])
        modules = self.root / "trivy-modules"
        trivy = commands.scan("trivy", archive, self.root, self.root, modules=modules)
        self.assertEqual(trivy[trivy.index("--module-dir") + 1], str(modules))
        self.assertEqual(trivy[trivy.index("--input") + 1], str(archive))
        for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan", "--list-all-pkgs"):
            self.assertIn(flag, trivy)
        for name in ("grype", "syft"):
            self.assertIn(f"docker-archive:{archive}", commands.scan(name, archive, None, self.root))
        self.assertIn("--download-db-only", commands.trivy_download(self.root, "sha256:" + "a" * 64, modules))
        for setting in ("auto-update: false", "validate-age: true", "validate-by-hash-on-start: true",
                        "max-allowed-built-age: 120h"):
            self.assertIn(setting, commands.grype_config(120))


class IntegrityAndStateTest(ScratchTest):
    def test_manifest_is_sorted_and_detects_tampering(self):
        write(self.root / "b", "second")
        write(self.root / "a", "first")
        path = self.root / "SHA256SUMS"
        expected = write_manifest(self.root, path, ["b", "a"])
        self.assertEqual(list(expected), ["a", "b"])
        verify_files(self.root, manifest_entries(path))
        write(self.root / "b", "altered")
        with self.assertRaisesRegex(CollectionError, "SHA-256 mismatch"):
            verify_files(self.root, expected)

    def test_manifest_rejects_parent_path(self):
        path = write(self.root / "SHA256SUMS", "a" * 64 + "  ../outside\n")
        with self.assertRaisesRegex(CollectionError, "Unsafe manifest path"):
            manifest_entries(path)

    def test_stage_retry_retains_failed_output_and_reuses_verified_success(self):
        stage = Path("export")
        with run_lock(self.root) as fd:
            stages = Stages(self.root, fd, False, "plan", 0)

            def failure(folder, _runner):
                write(folder / "image.tar", "partial")
                raise OSError(errno.ENOSPC, "No space left on device")

            with self.assertRaisesRegex(CollectionError, "Disk space or quota exhausted"):
                stages.execute(stage, failure)
            first = self.root / stage / "attempt-000001"
            self.assertEqual(read_json(first / "result.json")["status"], "failed")
            self.assertFalse((first / "SHA256SUMS").exists())
            with self.assertRaisesRegex(CollectionError, "--retry-failed"):
                stages.review([stage])
            with self.assertRaisesRegex(CollectionError, "Another collector"):
                with run_lock(self.root):
                    self.fail("Run lock was acquired twice")
            retry = Stages(self.root, fd, True, "plan", 0)
            retry.review([stage])
            second = retry.execute(stage, lambda folder, _: write(folder / "image.tar", "complete"))
            self.assertNotEqual(first, second)
            self.assertEqual((first / "image.tar").read_text(), "partial")
            resume = Stages(self.root, fd, False, "plan", 0)
            resume.review([stage])
            unused = Mock(side_effect=AssertionError("completed stage was replaced"))
            self.assertEqual(resume.execute(stage, unused), second)
            unused.assert_not_called()
            write(second / "image.tar", "corrupt")
            with self.assertRaisesRegex(CollectionError, "SHA-256 mismatch"):
                Stages(self.root, fd, True, "plan", 0).review([stage])

    def test_interruption_and_missing_dependency_require_attention(self):
        later = self.root / "export" / "attempt-000001"
        later.mkdir(parents=True)
        with run_lock(self.root) as fd:
            stages = Stages(self.root, fd, False, "plan", 0)
            with self.assertRaisesRegex(CollectionError, "interrupted"):
                stages.review([Path("export")])
            retry = Stages(self.root, fd, True, "plan", 0)
            with self.assertRaisesRegex(CollectionError, "incomplete dependency"):
                retry.review([Path("build"), Path("export")])

    def test_nonzero_command_preserves_exit_code_logs_and_drops_scanner_env(self):
        with run_lock(self.root) as fd, patch.dict(os.environ, {"GRYPE_DB_AUTO_UPDATE": "true"}):
            process = Mock()
            process.wait.return_value = 23
            with patch("collection.core.subprocess.Popen", return_value=process) as launch:
                with self.assertRaises(CommandError) as error:
                    Runner(self.root, fd).run("scan", ["grype", "single argument with spaces"])
            self.assertEqual(error.exception.exit_code, 23)
            self.assertNotIn("GRYPE_DB_AUTO_UPDATE", launch.call_args.kwargs["env"])
            self.assertEqual(launch.call_args.args[0][-1], "single argument with spaces")
            self.assertFalse(launch.call_args.kwargs.get("shell", False))
            records = [json.loads(line) for line in (self.root / "commands.jsonl").read_text().splitlines()]
            self.assertEqual([record["event"] for record in records], ["started", "finished"])
            self.assertEqual(records[-1]["exit_code"], 23)

    def test_disk_space_check_stops_stage_before_any_work(self):
        action = Mock()
        with run_lock(self.root) as fd, patch("collection.core.shutil.disk_usage", return_value=Mock(free=10)):
            with self.assertRaisesRegex(CollectionError, "Insufficient disk space"):
                Stages(self.root, fd, False, "plan", 11).execute(Path("build"), action)
        action.assert_not_called()

    def test_symlinked_output_parent_is_rejected(self):
        protected = self.root / "protected"
        protected.mkdir()
        marker = write(protected / "historical", "unchanged")
        alias = self.root / "alias"
        alias.symlink_to(protected, target_is_directory=True)
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["run", "--output-dir", str(alias / "new"), "--init-db"]), 1)
        self.assertIn("without symbolic links", errors.getvalue())
        self.assertEqual(list(protected.iterdir()), [marker])

    def test_resume_rejects_symlinked_paths_before_writes(self):
        marker = write(self.root / "protected" / "historical", "unchanged")
        for name in (".lock", "work", "resume-checks", "images", "environment/attempt-000001"):
            for lock_exists in (False, True) if name != ".lock" else (False,):
                with self.subTest(name=name, lock_exists=lock_exists):
                    parent = self.root / f"case-{name.replace('/', '-')}-{lock_exists}"
                    root = self.incomplete_run(parent)
                    link = root / name
                    link.parent.mkdir(parents=True, exist_ok=True)
                    if lock_exists:
                        write(root / ".lock", "")
                    link.symlink_to(marker if name == ".lock" else marker.parent)
                    with patch.object(Runner, "run", side_effect=AssertionError("unexpected command")), \
                            contextlib.redirect_stderr(io.StringIO()) as errors:
                        self.assertEqual(main(["resume", str(root), "--retry-failed"]), 1)
                    self.assertIn("symbolic link" if name == ".lock" else "Unexpected file type", errors.getvalue())
                    if not lock_exists and name != ".lock":
                        self.assertFalse((root / ".lock").exists())
                    self.assertEqual(list(marker.parent.iterdir()), [marker])
                    self.assertEqual(marker.read_text(), "unchanged")

    def test_resume_rejects_aliased_run_root(self):
        root = self.incomplete_run(self.root)
        alias = self.root / "alias"
        alias.symlink_to(root, target_is_directory=True)
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["resume", str(alias)]), 1)
        self.assertIn("without symbolic links", errors.getvalue())
        self.assertFalse((root / ".lock").exists())

    def incomplete_run(self, parent):
        root = parent / "20261218T200032Z.test"
        root.mkdir(parents=True)
        write_json(root / "run.json", {"schema_version": 2, "run_id": root.name,
                                      "output_parent": str(parent), "reserve_bytes": 0,
                                      "images": [select(discover(), ["3.12"], ["alpine3.21"])[0].record(
                                          REPOSITORY)]})
        return root

    def test_checksum_manifest_cannot_certify_an_incomplete_run(self):
        root = self.incomplete_run(self.root)
        write_manifest(root, root / "SHA256SUMS", ["run.json"])
        for command in ("status", "resume"):
            with patch.object(Runner, "run", side_effect=AssertionError("unexpected command")), \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(main([command, str(root)]), 1)
            self.assertIn("planned stages are incomplete", errors.getvalue())

    def test_completed_attempt_needs_its_required_outputs(self):
        root = self.incomplete_run(self.root)
        stage = Path("images/3.12/alpine3.21/context")
        with run_lock(root) as fd:
            stages = Stages(root, fd, False, sha256(root / "run.json"), 0)
            stages.execute(stage, lambda folder, _: write(folder / "arbitrary.txt", "checksummed"))
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["resume", str(root)]), 1)
        self.assertIn("missing required outputs", errors.getvalue())
        self.assertIn("Dockerfile", errors.getvalue())

    def test_interruption_before_launch_prevents_subprocess_and_records_interrupt(self):
        with run_lock(self.root) as fd:
            runner = Runner(self.root, fd)
            previous = signal.signal(signal.SIGTERM, interrupt)
            log = runner.log

            def interrupt_after_start(entry):
                log(entry)
                if entry["event"] == "started":
                    signal.raise_signal(signal.SIGTERM)

            try:
                with patch.object(runner, "log", side_effect=interrupt_after_start), \
                        patch("collection.core.subprocess.Popen") as launch:
                    with self.assertRaises(KeyboardInterrupt):
                        runner.run("child", [sys.executable, "-c", "pass"])
                launch.assert_not_called()
                self.assertIs(signal.getsignal(signal.SIGTERM), interrupt)
            finally:
                signal.signal(signal.SIGTERM, previous)
        records = [json.loads(line) for line in (self.root / "commands.jsonl").read_text().splitlines()]
        self.assertEqual([record["event"] for record in records], ["started", "finished"])
        self.assertIsNone(records[-1]["exit_code"])
        self.assertNotIn("launch_utc", records[-1])
        self.assertEqual(records[-1]["interrupt_signal"], "SIGTERM")

    def test_interruption_during_popen_kills_and_reaps_child(self):
        popen = subprocess.Popen
        children = []

        def cleanup():
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.wait()

        self.addCleanup(cleanup)

        def interrupt_after_spawn(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            signal.raise_signal(signal.SIGTERM)
            return child

        with run_lock(self.root) as fd:
            stages = Stages(self.root, fd, False, "plan", 0)
            previous = signal.signal(signal.SIGTERM, interrupt)
            try:
                with patch("collection.core.subprocess.Popen", side_effect=interrupt_after_spawn):
                    with self.assertRaises(KeyboardInterrupt):
                        stages.execute(Path("build"), lambda _, runner: runner.run(
                            "child", [sys.executable, "-c", "import time; time.sleep(60)"]))
                self.assertIs(signal.getsignal(signal.SIGTERM), interrupt)
                self.assertEqual(children[0].returncode, -signal.SIGKILL)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(children[0].pid, os.WNOHANG)
            finally:
                signal.signal(signal.SIGTERM, previous)
        folder = self.root / "build/attempt-000001"
        self.assertEqual(read_json(folder / "result.json")["status"], "interrupted")
        records = [json.loads(line) for line in (folder / "commands.jsonl").read_text().splitlines()]
        self.assertEqual(records[-1]["exit_code"], -signal.SIGKILL)
        self.assertEqual(records[-1]["interrupt_signal"], "SIGTERM")
        with run_lock(self.root):
            pass

    def test_real_subprocess_interruption_preserves_logs_and_releases_lock(self):
        code = ("import os, signal, time; print('ready', flush=True); time.sleep(0.2); "
                "os.kill(os.getppid(), signal.SIGINT); time.sleep(60)")
        with run_lock(self.root) as fd:
            stages = Stages(self.root, fd, False, "plan", 0)
            previous = signal.signal(signal.SIGINT, signal.default_int_handler)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    stages.execute(Path("build"), lambda _, runner:
                                   runner.run("child", [sys.executable, "-c", code]))
                self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
            finally:
                signal.signal(signal.SIGINT, previous)
        folder = self.root / "build/attempt-000001"
        self.assertEqual(read_json(folder / "result.json")["status"], "interrupted")
        self.assertEqual((folder / "child.stdout.log").read_text(), "ready\n")
        log = [json.loads(line) for line in (folder / "commands.jsonl").read_text().splitlines()]
        self.assertEqual(log[-1]["exit_code"], -signal.SIGKILL)
        self.assertEqual(log[-1]["interrupt_signal"], "SIGINT")
        with run_lock(self.root):
            pass

    def test_real_subprocess_deadline_kills_child_and_records_exit(self):
        with run_lock(self.root) as fd:
            runner = Runner(self.root, fd, {"command": 0.1, "build": 5})
            with self.assertRaisesRegex(CommandError, "timed out after 0.1 seconds"):
                runner.run("child", [sys.executable, "-c", "import time; time.sleep(60)"])
        log = [json.loads(line) for line in (self.root / "commands.jsonl").read_text().splitlines()]
        self.assertEqual(log[-1]["exit_code"], -signal.SIGKILL)


class ExecutionTest(ScratchTest):
    def test_scanner_ignores_host_module_and_configuration_paths(self):
        host = self.root / "host"
        write(host / ".trivy/modules/inherited.wasm", "host module")
        write(host / "config/trivy.yaml", "severity: CRITICAL")
        attempt = self.root / "attempt"
        modules = attempt / "trivy-modules"
        modules.mkdir(parents=True)
        argv = commands.scan("trivy", self.root / "image.tar", attempt / "cache", attempt, modules=modules)
        inherited = {"HOME": str(host), "XDG_CONFIG_HOME": str(host / "config"),
                     "TRIVY_MODULE_DIR": str(host / ".trivy/modules"), "TRIVY_CONFIG": "trivy.yaml",
                     "HTTPS_PROXY": "http://user:secret@example.invalid", "LD_PRELOAD": "host.so"}
        with run_lock(attempt) as fd, patch.dict(os.environ, inherited):
            process = Mock()
            process.wait.return_value = 0
            with patch("collection.core.subprocess.Popen", return_value=process) as launch:
                runner = Runner(attempt, fd)
                runner.run("trivy", argv)
                effective = launch.call_args.kwargs["env"]
                self.assertEqual(effective["HOME"], str(attempt / "scanner/trivy/home"))
                self.assertEqual(effective["XDG_CONFIG_HOME"], str(attempt / "scanner/trivy/config"))
                self.assertTrue(set(inherited).difference({"HOME", "XDG_CONFIG_HOME"}).isdisjoint(effective))
                arguments = launch.call_args.args[0]
                self.assertEqual(arguments[arguments.index("--module-dir") + 1], str(modules))
                self.assertEqual(arguments[arguments.index("--config") + 1], "")
                self.assertEqual(arguments[arguments.index("--ignorefile") + 1], "")
                write(modules / "unexpected.wasm", "not allowed")
                with self.assertRaisesRegex(CollectionError, "module directory is not empty"):
                    runner.run("trivy-again", argv)
                self.assertEqual(launch.call_count, 1)
        self.assertNotIn("secret", (attempt / "commands.jsonl").read_text())

    def test_preflight_rejects_incompatible_scanner_api_and_builder(self):
        valid = preflight_outputs(self.root)
        binary = write(self.root / "test-tool", "binary")
        cases = {
            "syft-version": ("Version: 1.57.0", "Expected syft 1.58.0"),
            "docker-version": (valid["docker-version"].replace('"1.57"', '"1.47"', 1), "API 1.47 is incompatible"),
            "builder-inspect": (valid["builder-inspect"].replace("linux/amd64", "linux/arm64"), "Expected a running"),
            "docker-context": ("null", "local Unix-socket Docker context"),
        }
        for command, (output, error) in cases.items():
            with self.subTest(command=command):
                folder = self.root / command
                folder.mkdir()

                def fake_run(runner, name, argv, *, stdout=None, env=None):
                    return write(stdout or runner.folder / f"{name}.stdout.log",
                                 output if name == command else valid.get(name, "stable output"))

                with run_lock(folder) as fd, patch.dict(os.environ, {"PATH": "/usr/bin"}, clear=True), \
                        patch("collection.environment.shutil.which", return_value=str(binary)), \
                        patch.object(Runner, "run", autospec=True, side_effect=fake_run):
                    with self.assertRaisesRegex(CollectionError, error):
                        environment.capture_environment(folder, Runner(folder, fd), str(self.root))

    def test_resume_rejects_effective_docker_configuration_drift_without_logging_secrets(self):
        valid = preflight_outputs(self.root)
        binary = write(self.root / "test-tool", "binary")
        config = write(self.root / "docker-config/config.json", '{"proxies": {}}')
        prior = self.root / "prior"
        prior.mkdir()

        def fake_run(runner, name, argv, *, stdout=None, env=None):
            return write(stdout or runner.folder / f"{name}.stdout.log", valid.get(name, "stable output"))

        env = {"PATH": "/usr/bin", "DOCKER_CONFIG": str(config.parent),
               "HTTPS_PROXY": "http://user:secret@example.invalid"}
        with run_lock(self.root) as fd, patch.dict(os.environ, env, clear=True), \
                patch("collection.environment.shutil.which", return_value=str(binary)), \
                patch.object(Runner, "run", autospec=True, side_effect=fake_run):
            runner = Runner(prior, fd)
            environment.capture_environment(prior, runner, str(self.root))
            environment.recheck_environment(self.root, prior, fd, runner.timeouts, str(self.root))
            write(config, '{"auths": {"registry": {"auth": "secret"}}}')
            with self.assertRaisesRegex(CollectionError, "environment changed .*docker_config_sha256"):
                environment.recheck_environment(self.root, prior, fd, runner.timeouts, str(self.root))
        self.assertNotIn("secret", (prior / "execution.json").read_text())
        for attempt in (self.root / "resume-checks").iterdir():
            self.assertNotIn("secret", (attempt / "execution.json").read_text())

    def test_export_refuses_missing_or_retagged_images_before_docker_save(self):
        tag = "image:tag"
        build = self.root / "build"
        build.mkdir()
        image, _ = archive_fixture(self.root / "image.tar", tag)
        write_json(build / "image-inspect.json", [image])
        write_json(build / "build-identity.json", {"tag": tag, "docker_image_id": image["Id"]})
        for missing in (True, False):
            with self.subTest(missing=missing):
                def fake_run(name, argv, *, stdout=None):
                    if missing:
                        raise CollectionError("image not found")
                    return write(stdout, json.dumps([dict(image, Id="sha256:" + "f" * 64)]))

                runner = Mock(run=Mock(side_effect=fake_run))
                with self.assertRaisesRegex(CollectionError, "Restore the exact image .* will not rebuild"):
                    export_image(build, self.root, runner, 0)
                self.assertEqual([call.args[0] for call in runner.run.call_args_list], ["image-inspect-before-save"])


class ValidationTest(ScratchTest):
    def test_archive_identity_and_truncation(self):
        archive = self.root / "image.tar"
        image, config_digest = archive_fixture(archive, "test:tag")
        identity = inspect_archive(archive, image, "test:tag", self.root)
        self.assertEqual(identity["config_digest"], config_digest)
        self.assertEqual(identity["oci_manifest_digests"], [image["Id"]])
        self.assertEqual(identity["archive_sha256"], sha256(archive))
        with archive.open("r+b") as stream:
            stream.truncate(1600)
        with self.assertRaisesRegex(CollectionError, "archive"):
            inspect_archive(archive, image, "test:tag", self.root)

    def test_archive_rejects_legacy_modified_and_mislabeled_layers(self):
        archive = self.root / "image.tar"
        for option, error in (("legacy", "no OCI index"), ("changed_blob", "layer digest mismatch"),
                              ("wrong_diff_id", "uncompressed digest")):
            with self.subTest(option=option):
                image, _ = archive_fixture(archive, "test:tag", **{option: True})
                with self.assertRaisesRegex(CollectionError, error):
                    inspect_archive(archive, image, "test:tag", self.root)

    def test_reports_reject_bad_json_shape_and_wrong_identity(self):
        archive = self.root / "image.tar"
        digest = "sha256:" + "1" * 64
        for tool in ("trivy", "grype", "syft"):
            with self.subTest(tool=tool):
                report = self.root / f"{tool}.json"
                write_json(report, report_fixture(tool, archive, digest))
                self.assertEqual(validate_report(tool, report, archive, digest)["tool"], tool)
                with self.assertRaisesRegex(CollectionError, "configuration digest"):
                    validate_report(tool, report, archive, "sha256:" + "0" * 64)
                with self.assertRaisesRegex(CollectionError, "report input"):
                    validate_report(tool, report, self.root / "other.tar", digest)
                write_json(report, {})
                with self.assertRaises(CollectionError):
                    validate_report(tool, report, archive, digest)
                write(report, '{"truncated":')
                with self.assertRaisesRegex(CollectionError, "Invalid JSON"):
                    validate_report(tool, report, archive, digest)

    def test_database_age_is_enforced(self):
        identity = {"max_age_hours": 120, "trivy": {"UpdatedAt": CONFIG_TIME}, "grype": {"built": CONFIG_TIME}}
        with patch("collection.database.utc_now", return_value=CHECK_TIME):
            database.check_freshness(identity)
        with patch("collection.database.utc_now", return_value=datetime(2026, 12, 25, tzinfo=timezone.utc)):
            with self.assertRaisesRegex(CollectionError, r"database is stale.*2026-12-23T19:00:00"):
                database.check_freshness(identity)

    def test_database_display_earliest_expiration_and_accepts_exact_boundary(self):
        identity = {"max_age_hours": 120, "trivy": {"UpdatedAt": CONFIG_TIME},
                    "grype": {"built": "2026-12-18T06:20:06Z"}}
        with contextlib.redirect_stderr(io.StringIO()) as text:
            database.display_expiration(identity)
        self.assertIn("first deadline: 2026-12-23T06:20:06+00:00", text.getvalue())
        with patch("collection.database.utc_now", return_value=database.expiration(identity)["grype"]):
            database.check_freshness(identity)

    def test_reused_expired_snapshot_is_reported_before_native_status(self):
        source = self.root / "pilot"
        pilot_fixture(source)
        folder = self.root / "database"
        folder.mkdir()
        runner = Mock()
        plan = {"database": {"source": str(source), "max_age_hours": 120}}
        with patch("collection.database.utc_now", return_value=datetime(2026, 12, 25, tzinfo=timezone.utc)), \
                contextlib.redirect_stderr(io.StringIO()) as text:
            with self.assertRaisesRegex(CollectionError, "database is stale"):
                database.prepare_snapshot(folder, runner, plan, 0)
        self.assertIn("first deadline: 2026-12-23T19:00:00+00:00", text.getvalue())
        runner.run.assert_not_called()

    def test_working_database_cannot_change_pilot_or_preserved_bytes(self):
        pilot = self.root / "pilot"
        pilot_fixture(pilot)
        snapshot = self.root / "snapshot"
        snapshot.mkdir()
        database.import_snapshot(pilot, snapshot, 0)
        name = database.DATABASE_FILES[0]
        original = pilot / "databases" / name
        preserved = snapshot / "databases" / name
        identity = {"files": {name: sha256(original)}}
        directory = self.root / "work"
        directory.mkdir()
        work = database.WorkingDatabases(snapshot / "databases", directory, identity, 0)
        work.prepare("trivy")
        write(directory / name, "changed during scan")
        with self.assertRaisesRegex(CollectionError, "SHA-256 mismatch"):
            work.verify("trivy")
        self.assertEqual(original.read_bytes(), preserved.read_bytes())

    def test_scan_rechecks_age_after_working_cache_verification(self):
        identity = {"max_age_hours": 120, "trivy": {"UpdatedAt": CONFIG_TIME}, "grype": {"built": CONFIG_TIME}}
        for tool in ("trivy", "grype"):
            with self.subTest(tool=tool):
                root = self.root / tool
                archive = write(root / "export/image.tar", "archive")
                write_json(archive.parent / "archive.json", {
                    "archive_sha256": sha256(archive), "archive_bytes": 7, "image_bytes": 7,
                })
                snapshot = root / "snapshot"
                name = next(name for name in database.DATABASE_FILES if name.startswith(f"{tool}/"))
                original = write(snapshot / "databases" / name, "preserved")
                working = root / "work"
                working.mkdir()
                work = database.WorkingDatabases(snapshot / "databases", working,
                                                 dict(identity, files={name: sha256(original)}), 0)
                deadline = database.expiration(identity)[tool]
                clock = deadline - timedelta(seconds=1)
                verify = work.verify

                def verify_across_deadline(scanner):
                    nonlocal clock
                    verify(scanner)
                    clock = deadline + timedelta(seconds=1)

                with run_lock(root) as fd, \
                        patch("collection.database.utc_now", side_effect=lambda: clock), \
                        patch("collection.core.utc_now", side_effect=lambda: clock), \
                        patch.object(work, "verify", side_effect=verify_across_deadline), \
                        patch("collection.core.subprocess.Popen",
                              side_effect=AssertionError("scanner launched after database expiration")) as launch:
                    stages = Stages(root, fd, False, "plan", 0)
                    with self.assertRaisesRegex(CollectionError, f"{tool} database is stale"):
                        stages.execute(Path(tool), lambda folder, runner:
                                       collect_report(tool, archive.parent, snapshot, work, working, folder, runner))
                launch.assert_not_called()
                attempt = root / tool / "attempt-000001"
                self.assertEqual(read_json(attempt / "result.json")["status"], "failed")
                self.assertFalse((attempt / "validation.json").exists())

    def test_scan_launch_window_is_recorded_and_must_be_within_database_age(self):
        identity = {"max_age_hours": 120, "trivy": {"UpdatedAt": CONFIG_TIME}, "grype": {"built": CONFIG_TIME}}
        deadline = database.expiration(identity)["trivy"]
        before = deadline - timedelta(seconds=1)
        after = deadline + timedelta(seconds=1)
        for expires_during_launch in (True, False):
            with self.subTest(expires_during_launch=expires_during_launch):
                root = self.root / str(expires_during_launch)
                archive = write(root / "export/image.tar", "archive")
                digest = "sha256:" + "1" * 64
                write_json(archive.parent / "archive.json", {
                    "archive_sha256": sha256(archive), "archive_bytes": 7, "image_bytes": 7, "config_digest": digest,
                })
                work = Mock(identity=identity, reserve=0)
                work.prepare.return_value = root / "cache"
                clock = before
                process = Mock(pid=123)

                def launch(*_args, stdout, **_kwargs):
                    nonlocal clock
                    if expires_during_launch:
                        clock = after
                    else:
                        stdout.write(json.dumps(report_fixture("trivy", archive, digest)).encode())
                    return process

                def finish(**_kwargs):
                    nonlocal clock
                    clock = after
                    return -signal.SIGKILL if expires_during_launch else 0

                process.wait.side_effect = finish
                with run_lock(root) as fd, \
                        patch("collection.database.utc_now", side_effect=lambda: clock), \
                        patch("collection.core.utc_now", side_effect=lambda: clock), \
                        patch("collection.core.subprocess.Popen", side_effect=launch), \
                        patch("collection.core.os.killpg") as kill:
                    stages = Stages(root, fd, False, "plan", 0)

                    def scan(folder, runner):
                        collect_report("trivy", archive.parent, root, work, root, folder, runner)

                    if expires_during_launch:
                        with self.assertRaisesRegex(CollectionError, "trivy database is stale"):
                            stages.execute(Path("trivy"), scan)
                        kill.assert_called_once_with(process.pid, signal.SIGKILL)
                    else:
                        stages.execute(Path("trivy"), scan)
                        kill.assert_not_called()
                attempt = root / "trivy/attempt-000001"
                records = [json.loads(line) for line in (attempt / "commands.jsonl").read_text().splitlines()]
                self.assertEqual(records[-1]["launch_utc"], before.isoformat())
                confirmed = after if expires_during_launch else before
                self.assertEqual(records[-1]["launch_confirmed_utc"], confirmed.isoformat())
                self.assertEqual(records[-1]["time_utc"], after.isoformat())
                result = read_json(attempt / "result.json")
                self.assertEqual(result["status"], "failed" if expires_during_launch else "completed")

    def test_database_initialization_resolves_and_downloads_only_the_pinned_trivy_digest(self):
        payload = b'{"schemaVersion":2}'
        digest = sha256_bytes(payload)
        observed = []

        def fake_run(name, argv, *, stdout=None, env=None):
            observed.append(argv)
            if name == "trivy-db-oci-descriptor":
                return write(stdout, json.dumps({"digest": digest}))
            if name == "trivy-db-oci-manifest":
                return write(stdout, payload)
            return None

        with patch("collection.core.shutil.disk_usage", return_value=Mock(free=100 * database.GIB)):
            origin = database.initialize_snapshot(self.root, Mock(run=Mock(side_effect=fake_run)), 0, str(self.root))
        self.assertEqual(origin["trivy_oci_digest"], digest)
        self.assertIn(f"{commands.TRIVY_DB_REPOSITORY}:2", observed[0])
        for command in observed[1:3]:
            self.assertIn(f"{commands.TRIVY_DB_REPOSITORY}@{digest}", command)
        self.assertIn("--download-db-only", observed[2])
        self.assertEqual(observed[3][-2:], ["db", "update"])


class MockedRunTest(ScratchTest):
    def test_failed_report_retries_without_rebuilding_or_replacing_completed_artifacts(self):
        pilot = self.root / "pilot"
        db_status = pilot_fixture(pilot)
        output = self.root / "output"
        seen = []
        image = {}
        config_digest = None
        fail = True
        preflight = preflight_outputs(self.root)
        binary = write(self.root / "test-tool", "binary")

        def fake_run(runner, name, argv, *, stdout=None, env=None, cwd=None, check_launch=None):
            nonlocal image, config_digest, fail
            if check_launch is not None:
                check_launch(CHECK_TIME)
            seen.append(name)
            path = stdout or runner.folder / f"{name}.stdout.log"
            if name == "grype-db-status":
                return write(path, json.dumps(db_status))
            if name == "build":
                tag = argv[argv.index("--tag") + 1]
                image, config_digest = archive_fixture(self.root / "fixture.tar", tag)
                write(runner.folder / "buildx.iid", image["Id"])
                write_json(runner.folder / "buildx-build.json", {"containerimage.config.digest": config_digest,
                                                                "containerimage.digest": image["Id"]})
                write(runner.folder / "build.stderr.log", "")
                return write(path, "")
            if name in ("image-inspect", "image-inspect-before-save"):
                return write(path, json.dumps([image]))
            if name == "image-save":
                return write(path, (self.root / "fixture.tar").read_bytes())
            if name in ("trivy", "grype", "syft"):
                archive = Path(argv[argv.index("--input") + 1] if name == "trivy"
                               else next(arg for arg in argv if arg.startswith("docker-archive:")).split(":", 1)[1])
                report = report_fixture(name, archive, config_digest)
                if name == "grype":
                    report["descriptor"].update(
                        db={"status": db_status},
                        configuration={"db": {"auto-update": False, "validate-age": True,
                                              "validate-by-hash-on-start": True,
                                              "max-allowed-built-age": 120 * 3600 * 10**9}},
                    )
                    if fail:
                        fail = False
                        return write(path, '{"partial":')
                return write(path, json.dumps(report))
            return write(path, preflight.get(name, "stable output"))

        arguments = ["run", "--output-dir", str(output), "--reuse-db", str(pilot),
                     "--python-version", "3.12", "--os-variant", "alpine3.21", "--containerd-root", str(self.root)]
        with patch.object(Runner, "run", autospec=True, side_effect=fake_run), \
                patch.dict(os.environ, {"PATH": "/usr/bin", "DOCKER_CONFIG": str(self.root)}, clear=True), \
                patch("collection.environment.shutil.which", return_value=str(binary)), \
                patch("collection.core.shutil.disk_usage", return_value=Mock(free=100 * database.GIB)), \
                patch("collection.database.utc_now", return_value=CHECK_TIME), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(arguments), 1)
            root = next(output.iterdir())
            report_stage = root / "images/3.12/alpine3.21/grype"
            failed = report_stage / "attempt-000001"
            self.assertTrue((failed / "result.json").exists(), errors.getvalue())
            self.assertEqual(read_json(failed / "result.json")["status"], "failed")
            self.assertFalse((root / "SHA256SUMS").exists())
            self.assertEqual(main(["resume", str(root)]), 1)
            pending_work = write(root / "work/session-interrupted/partial", "retained")
            with patch("collection.database.utc_now", return_value=datetime(2026, 12, 25, tzinfo=timezone.utc)):
                self.assertEqual(main(["resume", str(root), "--retry-failed"]), 1)
            self.assertEqual(seen.count("grype"), 1)
            self.assertIn("first deadline: 2026-12-23T19:00:00+00:00", errors.getvalue())
            self.assertEqual(main(["resume", str(root), "--retry-failed"]), 0)
            self.assertEqual(main(["resume", str(root)]), 0)
            self.assertEqual(pending_work.read_text(), "retained")
            self.assertEqual(seen.count("build"), 1)
            self.assertEqual(seen.count("image-save"), 1)
            self.assertEqual(seen.count("trivy"), 1)
            self.assertEqual(seen.count("grype"), 2)
            self.assertEqual(seen.count("syft"), 1)
            self.assertNotIn("grype-db-update", seen)
            self.assertNotIn("trivy-db-download", seen)
            self.assertEqual((failed / "grype.json").read_text(), '{"partial":')
            self.assertEqual(read_json(report_stage / "attempt-000002/result.json")["status"], "completed")
            with contextlib.redirect_stdout(io.StringIO()) as status:
                self.assertEqual(main(["status", str(root)]), 0)
            self.assertEqual(json.loads(status.getvalue())["status"], "completed")
            write(report_stage / "attempt-000002/grype.json", "tampered")
            self.assertEqual(main(["resume", str(root), "--retry-failed"]), 1)
            self.assertEqual(main(["status", str(root)]), 1)
            self.assertEqual(seen.count("grype"), 2)
