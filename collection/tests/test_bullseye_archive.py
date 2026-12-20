"""Regression tests for the Bullseye context policy and APT-only validation inputs."""

import contextlib
import io
import json
import os
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from collection import bullseye_archive as archive
from collection.__main__ import main
from collection.catalog import REPOSITORY, discover
from collection.core import CollectionError, manifest_entries, read_json, verify_files
from collection.pipeline import capture_base, verify_stage_outputs
from collection.validation import sha256_bytes

from test_collection import ScratchTest, write


class ArchivePolicyTest(ScratchTest):
    def test_all_historical_transformations_preserve_every_unrelated_byte(self):
        images = [item for item in discover() if item.variant in archive.BASES]
        self.assertEqual(len(images), 12)
        for item in images:
            with self.subTest(version=item.version, variant=item.variant):
                original = item.dockerfile.read_bytes()
                derived = archive.derive(original, item.variant)
                base = archive.BASES[item.variant]
                expected_count = archive.UPDATES[item.variant]
                self.assertEqual(derived.count(b"APT::Update::Error-Mode=any"), expected_count)
                self.assertEqual(derived.count(archive.SECURITY_SHA256.encode()), expected_count)
                self.assertIn(archive.ARCHIVE_ENTRY.encode(), derived)
                restored = derived.replace(
                    (f"FROM {archive.pinned_reference(base)}\n\n" + archive.rewrite_sources()).encode(),
                    f"FROM {base['original_reference']}\n".encode(), 1,
                ).replace(
                    "".join(f"\t{command}; \\\n" for command in archive.apt_update()).encode(),
                    b"\tapt-get update; \\\n",
                )
                self.assertEqual(restored, original)
                self.assertEqual(item.dockerfile.read_bytes(), original)

    def test_unrecognized_from_and_update_layout_fail_closed(self):
        dockerfile = (REPOSITORY / "downloaded/3.9/bullseye/Dockerfile").read_bytes()
        for modified, message in (
            (dockerfile.replace(b"FROM buildpack-deps:bullseye", b"FROM buildpack-deps:bookworm"), "FROM"),
            (dockerfile.replace(b"apt-get update", b"apt-get --quiet update"), "APT update"),
        ):
            with self.assertRaisesRegex(CollectionError, message):
                archive.derive(modified, "bullseye")

    def test_source_rewrite_changes_only_the_exact_active_security_entry(self):
        sources = Path(self.root, "etc/apt/sources.list")
        extra = sources.with_name("sources.list.d")
        extra.mkdir(parents=True)
        original = f"# keep this comment, including {archive.OLD_ENTRY}\n" + "\n".join(archive.SOURCE_ENTRIES) + "\n"
        write(sources, original)
        script = archive.rewrite_sources().removeprefix("RUN ").replace("/etc/apt/", f"{sources.parent}/")
        subprocess.run(["sh", "-c", script], capture_output=True, check=True)
        self.assertEqual(sources.read_text(), original.replace(f"\n{archive.OLD_ENTRY}\n",
                                                               f"\n{archive.ARCHIVE_ENTRY}\n"))
        write(sources, original)
        write(extra / "unexpected.sources", "Types: deb\n")
        result = subprocess.run(["sh", "-c", script], capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sources.read_text(), original)

    def test_dry_runs_allow_only_explicit_bullseye_variants(self):
        output = self.root / "no-writes"
        common = ["run", "--dry-run", "--bullseye-security-archive", "--output-dir", str(output)]
        selections = (
            ["--os-family", "alpine"],
            ["--os-family", "debian"],
            ["--os-variant", "bookworm"],
            ["--os-variant", "slim-bookworm"],
            ["--os-variant", "bullseye", "--os-variant", "alpine3.21"],
            [],
        )
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")):
            for flags in selections:
                with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(main(common + flags), 1)
                    self.assertIn("requires only bullseye or slim-bullseye", errors.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as listing:
                self.assertEqual(main(common + ["--os-variant", "bullseye", "--os-variant", "slim-bullseye"]), 0)
            self.assertIn("12 configurations", listing.getvalue())
            self.assertIn(archive.NAME, listing.getvalue())
        self.assertFalse(output.exists())

    def test_prepares_two_checksummed_validation_contexts_without_docker(self):
        args = ["prepare-bullseye-apt-validation", "--output-dir", str(self.root)]
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
                contextlib.redirect_stdout(io.StringIO()) as response:
            self.assertEqual(main(args), 0)
        root = Path(response.getvalue().strip())
        self.assertEqual(root.parent, self.root)
        verify_files(root, manifest_entries(root / "INPUT-SHA256SUMS"))
        for variant in archive.BASES:
            with self.subTest(variant=variant):
                folder = root / variant
                original = (REPOSITORY / "downloaded" / "3.9" / variant / "Dockerfile").read_bytes()
                self.assertEqual((folder / "Dockerfile.original").read_bytes(), original)
                self.assertEqual((folder / "Dockerfile").read_bytes(), archive.derive(original, variant))
                self.assertIn(b"+++ Dockerfile", (folder / "Dockerfile.diff").read_bytes())
                validation = (folder / "Dockerfile.apt-validation").read_text()
                self.assertEqual(validation.count("APT::Update::Error-Mode=any"), archive.UPDATES[variant])
                self.assertEqual(validation.count("apt-get -s install"), 1)
                self.assertIn("apt-get download libbluetooth3=5.55-3.1+deb11u2", validation)
                self.assertIn("FROM scratch AS evidence", validation)
                self.assertNotIn("python.tar", validation)

    def test_new_archive_run_binds_derived_context_and_resume_keeps_fingerprint_check(self):
        output = self.root / "output"
        pilot = self.root / "pilot"
        pilot.mkdir()
        args = ["run", "--output-dir", str(output), "--reuse-db", str(pilot),
                "--os-variant", "bullseye", "--python-version", "3.9", "--bullseye-security-archive"]
        with patch("collection.core.shutil.disk_usage", return_value=Mock(free=10**12)), \
                patch("collection.pipeline.environment.capture_environment",
                      side_effect=CollectionError("Test stop before external commands")) as preflight, \
                patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(args), 1)
            self.assertIn("Test stop before external commands", errors.getvalue())
            run = next(output.iterdir())
            plan = read_json(run / "run.json")
            self.assertEqual(plan["build_context_policy"], archive.policy_for(["bullseye"]))
            context = run / "images/3.9/bullseye/context/attempt-000001"
            verify_files(context, manifest_entries(context / "SHA256SUMS"))
            derived = (context / "Dockerfile").read_bytes()
            self.assertEqual(sha256_bytes(derived), f"sha256:{plan['images'][0]['derived_dockerfile_sha256']}")
            with patch("collection.pipeline.collector_hashes", return_value={"changed": True}):
                self.assertEqual(main(["resume", str(run), "--retry-failed"]), 1)
            self.assertIn("Collector source changed", errors.getvalue())
            preflight.assert_called_once()

    def test_apt_guard_stops_install_on_failure_missing_index_or_changed_release(self):
        lists = self.root / "lists"
        lists.mkdir()
        main_releases = [str(lists / name) for name in ("main", "updates")]
        security = lists / "security"
        apt = write(self.root / "apt-get", f"""#!/bin/sh
set -eu
test \"$*\" = '-o APT::Update::Error-Mode=any update'
test ! -e {main_releases[0]}
test ! -e {main_releases[1]}
test ! -e {security}
if [ \"$SCENARIO\" = failed ]; then exit 100; fi
printf 'main' > {main_releases[0]}
if [ \"$SCENARIO\" != partial ]; then printf 'updates' > {main_releases[1]}; fi
if [ \"$SCENARIO\" = changed ]; then printf 'wrong' > {security}; else printf 'verified' > {security}; fi
""")
        apt.chmod(0o700)
        expected = sha256_bytes(b"verified").removeprefix("sha256:")
        with patch.multiple(archive, LIST_DIRECTORY=lists, MAIN_RELEASES=main_releases,
                            SECURITY_RELEASE=security, SECURITY_SHA256=expected):
            script = "\n".join((*archive.apt_update(), "printf 'install would run\\n'"))
        for scenario in ("failed", "partial", "changed", "valid"):
            with self.subTest(scenario=scenario):
                for path in (*main_releases, security):
                    write(Path(path), "stale")
                env = dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin", SCENARIO=scenario)
                result = subprocess.run(["sh", "-eu", "-c", script], env=env, capture_output=True, check=False)
                self.assertEqual(result.returncode == 0, scenario == "valid", result.stderr)
                self.assertEqual(b"install would run" in result.stdout, scenario == "valid")

    def test_build_log_must_show_success_for_each_update(self):
        check = f"{archive.SECURITY_RELEASE}: OK"
        log = f"#6 7.500 {check}\n#7 4.256 {check}\n"
        self.assertEqual(len(archive.verified_update_lines(log, "slim-bullseye")), 2)
        with self.assertRaisesRegex(CollectionError, "2 successful"):
            archive.verified_update_lines(f"#6 7.500 {check}\n#7 4.256 {check} (not verified)\n", "slim-bullseye")

    def test_capture_base_distinguishes_and_enforces_registry_platform_and_config_digests(self):
        config = {"os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": ["sha256:" + "b" * 64]}}
        config_bytes = json.dumps(config).encode()
        config_digest = sha256_bytes(config_bytes)
        manifest = json.dumps({"config": {"digest": config_digest}}).encode()
        platform_digest = sha256_bytes(manifest)
        index = json.dumps({"manifests": [{"digest": platform_digest,
                                         "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        index_digest = sha256_bytes(index)
        pin = {"original_reference": "debian:bullseye-slim", "registry_index_digest": index_digest,
               "platform_manifest_digest": platform_digest, "image_config_digest": config_digest}
        log = write(self.root / "build.stderr.log", f"#4 [1/2] FROM {archive.pinned_reference(pin)}\n")
        data = {"base-resolved-manifest": index, "base-linux-amd64-manifest": manifest,
                "base-linux-amd64-config": config_bytes}
        runner = Mock(run=Mock(side_effect=lambda name, argv, stdout: write(stdout, data[name])))
        capture_base(self.root, runner, pin)
        evidence = read_json(self.root / "base-provenance.json")
        for field in ("registry_index_digest", "platform_manifest_digest", "image_config_digest"):
            self.assertEqual(evidence[field], pin[field])
        with self.assertRaisesRegex(CollectionError, "configuration digest"):
            capture_base(self.root, runner, dict(pin, image_config_digest="sha256:" + "0" * 64))
        write(log, "#4 [1/2] FROM docker.io/library/debian:bullseye-slim@sha256:" + "0" * 64 + "\n")
        with self.assertRaisesRegex(CollectionError, "differs from the pinned base"):
            capture_base(self.root, runner, pin)

    def test_existing_stage_format_still_verifies_and_opted_in_context_requires_evidence(self):
        context = Path("images/3.9/bullseye/context")
        entries = dict.fromkeys(("Dockerfile", "input.json", "started.json"))
        completed = SimpleNamespace(completed={context: (self.root, entries)})
        for version in (1, 2):
            verify_stage_outputs({"schema_version": version}, completed)
        with self.assertRaisesRegex(CollectionError, "Dockerfile.diff, Dockerfile.original"):
            verify_stage_outputs({"schema_version": 2, "build_context_policy": archive.policy_for(["bullseye"])},
                                 completed)
