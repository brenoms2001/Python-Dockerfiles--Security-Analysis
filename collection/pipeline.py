"""Sequential collection and resumable run orchestration."""

import fcntl
import os
import re
import shutil
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

from . import bullseye_archive, commands, database, environment
from .catalog import REPOSITORY
from .core import (START, SUMS, CollectionError, CommandError, Stages, attempt_result, attempts,
                   check_space, directory_path, files_under, manifest_entries, open_directory, read_json,
                   require, sha256, timestamp, verify_files, write_json, write_manifest)
from .validation import (digest_value, inspect_archive, inspect_image, object_value,
                         platform_matches, sha256_bytes, validate_report)

TOOLS = ("trivy", "grype", "syft")
IMAGE_STAGES = ("context", "build", "export", *TOOLS, "validate")
REQUIRED_OUTPUTS = {
    "context": {"Dockerfile", "input.json"},
    "environment": {f"{name}.out" for name in commands.TOOL_COMMANDS} | {"git-commit.stdout.log"},
    "database": {"database.json", "grype-db-status.json"} | {f"databases/{name}" for name in database.DATABASE_FILES},
    "build": {"buildx.iid", "buildx-build.json", "image-inspect.json", "build-identity.json"},
    "export": {"image.tar", "archive.json", "image-archive-manifest.json", "image-archive-config.json"},
    **{tool: {f"{tool}.json", "validation.json"} for tool in TOOLS},
    "validate": {"image.json"},
}
LOCK = ".lock"
FINAL_TEMP = ".SHA256SUMS.tmp"


@contextmanager
def lock_file(root, *, shared=False):
    with open_directory(root) as directory_fd:
        flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDONLY if shared else os.O_RDWR)
        try:
            fd = os.open(LOCK, flags, dir_fd=directory_fd)
        except FileNotFoundError:
            if shared:
                yield None
                return
            # A restored run may have no lock. Inspect it before the first write.
            list(files_under(root))
            try:
                fd = os.open(LOCK, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
            except FileExistsError:
                fd = os.open(LOCK, flags, dir_fd=directory_fd)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"Invalid lock file: {root / LOCK}")
            yield fd
        finally:
            os.close(fd)


@contextmanager
def run_lock(root):
    with lock_file(root) as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise CollectionError(f"Another collector or its external command is using {root}") from exc
        list(files_under(root))
        yield fd


@contextmanager
def status_lock(root):
    with lock_file(root, shared=True) as fd:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                yield True
                return
        list(files_under(root))
        yield False


def collector_hashes():
    return {file.name: sha256(file) for file in sorted(Path(__file__).parent.glob("*.py"))}


def image_path(item):
    return Path("images", item["python_version"], item["os_variant"])


def run_stages(plan):
    images = [image_path(item) for item in plan["images"]]
    return ([path / "context" for path in images] + [Path("environment"), Path("database")]
            + [path / stage for path in images for stage in IMAGE_STAGES[1:]])


def run_inventory(root):
    return set(files_under(root, skip_directories=("work",))) - {LOCK, SUMS, FINAL_TEMP}


def preserve_context(item, folder, policy=None):
    source = REPOSITORY / item["dockerfile"]
    require(source.resolve() == source, f"Historical input is a symbolic link: {source}")
    target = folder / "Dockerfile"
    if policy is None:
        shutil.copyfile(source, target)
        require(sha256(target) == item["dockerfile_sha256"], f"Historical input changed: {source}")
        write_json(folder / "input.json", item)
        return
    original = source.read_bytes()
    require(sha256_bytes(original) == f"sha256:{item['dockerfile_sha256']}", f"Historical input changed: {source}")
    derived = bullseye_archive.derive(original, item["os_variant"])
    require(sha256_bytes(derived) == f"sha256:{item['derived_dockerfile_sha256']}",
            f"Derived Dockerfile changed since the run was planned: {source}")
    (folder / "Dockerfile.original").write_bytes(original)
    target.write_bytes(derived)
    (folder / "Dockerfile.diff").write_bytes(bullseye_archive.diff(original, derived))
    write_json(folder / "input.json", dict(item, build_context_policy=policy))


def prepare_apt_validation(output):
    """Write fresh validation inputs without starting Docker or accessing package repositories."""
    require(not any((parent / "run.json").exists() or (parent / SUMS).exists()
                    for parent in (output, *output.parents)),
            f"Validation output cannot be inside an existing experiment: {output}")
    variants = tuple(bullseye_archive.BASES)
    policy = bullseye_archive.policy_for(variants)
    with open_directory(output, create=True) as output_fd:
        name = Path(mkdtemp(prefix="bullseye-apt-validation.", dir=f"/proc/self/fd/{output_fd}")).name
    root = output / name
    write_json(root / "validation-plan.json", {
        "created_utc": timestamp(), "python_version": "3.9", "policy": policy,
        "collector_sha256": collector_hashes(),
    })
    for variant in variants:
        folder = root / variant
        folder.mkdir()
        source = Path("downloaded", "3.9", variant, "Dockerfile")
        path = REPOSITORY / source
        original = path.read_bytes()
        derived = bullseye_archive.derive(original, variant)
        preserve_context({
            "python_version": "3.9", "os_variant": variant, "os_family": "debian",
            "dockerfile": source.as_posix(), "dockerfile_sha256": sha256_bytes(original).removeprefix("sha256:"),
            "derived_dockerfile_sha256": sha256_bytes(derived).removeprefix("sha256:"),
        }, folder, policy)
        (folder / "Dockerfile.apt-validation").write_text(
            bullseye_archive.validation_dockerfile(original, variant), encoding="utf-8",
        )
    write_manifest(root, root / "INPUT-SHA256SUMS", list(files_under(root)))
    return root


def capture_base(folder, runner, expected=None):
    """Require registry identity evidence for pinned bases; preserve optional evidence for other builds."""
    log = (folder / "build.stderr.log").read_text(encoding="utf-8", errors="replace")
    reference = re.search(r"\bFROM ([^\s]+@sha256:[0-9a-f]{64})(?=\s|$)", log)
    if not reference:
        require(expected is None, "No resolved pinned base reference in the BuildKit log")
        write_json(folder / "base-provenance.json", {"status": "unavailable", "reason": "No resolved FROM line"})
        return

    resolved = reference[1]
    repository, digest = resolved.rsplit("@", 1)
    evidence = {"reference": resolved}
    if expected is not None:
        pinned = bullseye_archive.pinned_reference(expected)
        pinned_repository, index_digest = pinned.rsplit("@", 1)
        require(repository in (pinned_repository, pinned_repository.rsplit(":", 1)[0])
                and digest in (index_digest, expected["platform_manifest_digest"]),
                f"BuildKit base {resolved} differs from the pinned base {pinned}")
        repository, digest = pinned_repository, index_digest
        evidence.update(pinned_reference=pinned, platform=commands.PLATFORM)

    def fetch(name, argv):
        return runner.run(name, ["docker", "buildx", "imagetools", "inspect", *argv],
                          stdout=folder / f"{name}.json")

    def manifest(name, reference, expected):
        raw = fetch(name, ["--raw", reference])
        payload = raw.read_bytes()
        require(expected in {sha256_bytes(payload), sha256_bytes(payload.removesuffix(b"\n"))},
                f"Base registry object does not match digest: {reference}")
        return object_value(read_json(raw), name)

    try:
        raw = manifest("base-resolved-manifest", f"{repository}@{digest}", digest)
        require(expected is None or "manifests" in raw, "Pinned base did not resolve to a registry index")
        platform_manifest = raw
        if "manifests" in raw:
            evidence["registry_index_digest"] = digest
            candidates = [entry for entry in raw["manifests"] if platform_matches(entry.get("platform", {}))]
            require(len(candidates) == 1, f"Cannot identify a unique linux/amd64 base for {resolved}")
            digest = digest_value(candidates[0].get("digest"), "base platform digest")
            if expected is not None:
                require(digest == expected["platform_manifest_digest"], "Unexpected pinned amd64 manifest digest")
            platform_manifest = manifest("base-linux-amd64-manifest", f"{repository}@{digest}", digest)
        if expected is not None:
            config_descriptor = object_value(platform_manifest.get("config"), "base configuration descriptor")
            require(config_descriptor.get("digest") == expected["image_config_digest"],
                    "Unexpected base image configuration digest in the pinned amd64 manifest")
            evidence["image_config_digest"] = config_descriptor["digest"]
        configuration = fetch("base-linux-amd64-config",
                              ["--format", "{{json .Image}}", f"{repository}@{digest}"])
        config = object_value(read_json(configuration), "base configuration")
        require(platform_matches(config), f"Unexpected base platform for {resolved}")
        layers = config.get("rootfs", {}).get("diff_ids")
        require(isinstance(layers, list) and layers, f"Missing base layer identities for {resolved}")
        for layer in layers:
            digest_value(layer, "base image layer")
        evidence.update(status="captured", platform_manifest_digest=digest, diff_ids=layers)
    except (CommandError, CollectionError) as exc:
        if expected is not None or any(fragment in str(exc).lower() for fragment in ("no space left", "quota exceeded")):
            raise
        evidence.update(status="unavailable", reason=str(exc))
    write_json(folder / "base-provenance.json", evidence)


def build_image(item, root, context, folder, runner, reserve, policy=None):
    environment.check_docker_space(runner.execution, reserve)
    tag = (f"python-historical-{item['python_version']}-{item['os_variant']}:"
           f"{root.name.lower()}-{folder.name}")
    runner.run("build", commands.build(context, folder, tag, runner.execution["builder"]),
               env={"BUILDX_METADATA_PROVENANCE": "max"})
    if policy is not None:
        log = (folder / "build.stderr.log").read_text(encoding="utf-8", errors="replace")
        checks = bullseye_archive.verified_update_lines(log, item["os_variant"])
        write_json(folder / "apt-security-verification.json", {
            "policy": policy["name"], "inrelease": policy["security_inrelease"],
            "successful_update_checks": checks,
        })
    metadata = object_value(read_json(folder / "buildx-build.json"), "Buildx metadata")
    iid = digest_value((folder / "buildx.iid").read_text(encoding="utf-8").strip(), "Buildx image ID")
    inspection = runner.run("image-inspect", ["docker", "image", "inspect", tag],
                            stdout=folder / "image-inspect.json")
    image = inspect_image(inspection, tag)
    candidates = {image["Id"]}
    for key in ("containerimage.digest", "containerimage.config.digest"):
        if key in metadata:
            candidates.add(digest_value(metadata[key], key))
    require(iid in candidates, "Buildx image ID disagrees with build metadata and inspection")
    write_json(folder / "build-identity.json", {"tag": tag, "docker_image_id": image["Id"], "buildx_iid": iid})
    capture_base(folder, runner, policy["base_images"][item["os_variant"]] if policy else None)


def export_image(build, folder, runner, reserve):
    expected = read_json(build / "build-identity.json")
    tag = expected["tag"]
    image = inspect_image(build / "image-inspect.json", tag)
    require(image["Id"] == expected["docker_image_id"], "Inconsistent completed build identity")
    recovery = (f"Restore the exact image {image['Id']} with tag {tag} and retry the export, "
                "or start a new run. The collector will not rebuild a completed build.")
    try:
        inspection = runner.run("image-inspect-before-save", ["docker", "image", "inspect", tag],
                                stdout=folder / "image-inspect-before-save.json")
        current = inspect_image(inspection, tag)
    except CollectionError as exc:
        raise CollectionError(f"Cannot verify built image {tag} before export. {recovery} Details: {exc}") from exc
    require(current["Id"] == image["Id"] and current["RootFS"]["Layers"] == image["RootFS"]["Layers"],
            f"Built image tag changed before export (found {current['Id']}). {recovery}")
    environment.check_docker_space(runner.execution, reserve)
    check_space(folder, image["Size"] + reserve)
    archive = runner.run("image-save", commands.export(tag), stdout=folder / "image.tar")
    identity = inspect_archive(archive, image, tag, folder)
    build_metadata = read_json(build / "buildx-build.json")
    expected_config = build_metadata.get("containerimage.config.digest")
    if expected_config is not None:
        require(expected_config == identity["config_digest"], "Archive config differs from Buildx metadata")
    expected_manifest = build_metadata.get("containerimage.digest")
    if expected_manifest is not None:
        require(expected_manifest in identity["oci_manifest_digests"], "Archive manifest differs from Buildx metadata")
    base = read_json(build / "base-provenance.json")
    if base["status"] == "captured":
        layers = base["diff_ids"]
        require(identity["diff_ids"][:len(layers)] == layers, "Base layers do not match the exported image")
    identity["base_layers_verified"] = base["status"] == "captured"
    identity["image_bytes"] = image["Size"]
    write_json(folder / "archive.json", identity)


def collect_report(tool, export, snapshot, work, scratch, folder, runner):
    archive = export / "image.tar"
    identity = read_json(export / "archive.json")
    digest = identity["archive_sha256"]
    verify_files(export, {"image.tar": digest})
    env = {"TMPDIR": str(scratch)}
    cache = None
    if tool in ("trivy", "grype"):
        database.check_freshness(work.identity, tool)
        cache = work.prepare(tool)
    if tool == "grype":
        env["GRYPE_DB_CACHE_DIR"] = str(cache)
    modules = None
    if tool == "trivy":
        modules = folder / "trivy-modules"
        modules.mkdir(mode=0o700)
    check_space(scratch, work.reserve + max(identity["archive_bytes"], identity["image_bytes"]))

    def check_launch(at):
        database.check_freshness(work.identity, tool, at=at)

    report = runner.run(tool, commands.scan(tool, archive, cache, snapshot, modules=modules),
                        env=env, stdout=folder / f"{tool}.json",
                        check_launch=check_launch if cache is not None else None)
    verify_files(export, {"image.tar": digest})
    if cache is not None:
        work.verify(tool)
    validation = validate_report(tool, report, archive, identity["config_digest"], database=work.identity)
    write_json(folder / "validation.json", dict(validation, archive_sha256=digest, checked_utc=timestamp()))


def validate_image(item, export, reports, folder, root):
    identity = read_json(export / "archive.json")
    verify_files(export, {"image.tar": identity["archive_sha256"]})
    evidence = {}
    for tool, report in reports.items():
        validation = read_json(report / "validation.json")
        require(validation["archive_sha256"] == identity["archive_sha256"]
                and validation["config_digest"] == identity["config_digest"],
                f"{tool} validation does not match the saved archive")
        evidence[tool] = dict(validation, report=str((report / f"{tool}.json").relative_to(root)))
    write_json(folder / "image.json", {"configuration": item, "archive": identity, "reports": evidence,
                                       "validated_utc": timestamp()})


def verify_stage_outputs(plan, stages):
    for stage, (folder, entries) in stages.completed.items():
        required = {START, *REQUIRED_OUTPUTS[stage.name]}
        if plan["schema_version"] >= 2 and stage.name == "environment":
            required.add("execution.json")
        if plan["schema_version"] >= 2 and stage.name == "export":
            required.update(("image-archive-oci-index.json", "image-inspect-before-save.json"))
        if plan.get("build_context_policy"):
            if stage.name == "context":
                required.update(("Dockerfile.original", "Dockerfile.diff"))
            if stage.name == "build":
                required.update(("apt-security-verification.json", "base-provenance.json",
                                 "base-resolved-manifest.json", "base-linux-amd64-manifest.json",
                                 "base-linux-amd64-config.json"))
        missing = required - entries.keys()
        require(not missing, f"Completed stage is missing required outputs at {folder}: {', '.join(sorted(missing))}")


def verify_final_manifest(root, stages, stage_list):
    require(len(stages.completed) == len(stage_list),
            f"Final manifest exists but planned stages are incomplete: {root}")
    entries = manifest_entries(root / SUMS)
    require(run_inventory(root) == set(entries), f"Completed run inventory changed: {root}")
    verify_files(root, entries)


def run_pipeline(root, plan, lock_fd, retry, *, resuming=False):
    final = (root / SUMS).exists()
    stages = Stages(root, lock_fd, retry or final, sha256(root / "run.json"), plan["reserve_bytes"], plan.get("timeouts"))
    stage_list = run_stages(plan)
    try:
        stages.review(stage_list)
        verify_stage_outputs(plan, stages)
    finally:
        if resuming and Path("database") in stages.completed:
            snapshot, entries = stages.completed[Path("database")]
            if "database.json" in entries:
                database.display_expiration(read_json(snapshot / "database.json"))
    if final:
        verify_final_manifest(root, stages, stage_list)
        return
    if len(stages.completed) != len(stage_list):
        require(plan["collector_sha256"] == collector_hashes(),
                "Collector source changed since the run started; use the original collector or start a new run")
        execute_pending(root, plan, stages)

    require(len(stages.completed) == len(stage_list), "Cannot finalize a run with incomplete planned stages")
    verify_stage_outputs(plan, stages)
    temporary = root / FINAL_TEMP
    temporary.unlink(missing_ok=True)
    write_manifest(root, temporary, run_inventory(root))
    os.replace(temporary, root / SUMS)


@contextmanager
def work_session(work_root, needed):
    with open_directory(work_root, create=True) as directory_fd:
        for name in sorted(os.listdir(directory_fd)):
            print(f"Retaining working files from a previous session: {work_root / name}", file=sys.stderr)
        check_space(work_root, needed)
        with TemporaryDirectory(prefix="session-", dir=f"/proc/self/fd/{directory_fd}") as temporary:
            yield work_root / Path(temporary).name


def execute_pending(root, plan, stages):
    reserve = plan["reserve_bytes"]
    policy = plan.get("build_context_policy")
    environment_reused = Path("environment") in stages.completed
    for item in plan["images"]:
        stages.execute(image_path(item) / "context", lambda folder, _: preserve_context(item, folder, policy))
    preflight = stages.execute(Path("environment"), lambda folder, runner:
                               environment.capture_environment(folder, runner, plan["containerd_root"]))
    pending = {stage.name for stage in run_stages(plan) if stage not in stages.completed}
    pending_commands = pending - {"validate"}
    if environment_reused and pending_commands:
        check_space(root, reserve)
        environment.recheck_environment(root, preflight, stages.lock_fd, stages.timeouts, plan["containerd_root"])
    stages.execution = read_json(preflight / "execution.json")
    if pending & {"build", "export"}:
        environment.check_docker_space(stages.execution, reserve)
    snapshot = stages.execute(Path("database"),
                              lambda folder, runner: database.prepare_snapshot(folder, runner, plan, reserve))
    identity = read_json(snapshot / "database.json")
    copies = sum((snapshot / "databases" / name).stat().st_size for name in identity["files"]
                 if name.split("/", 1)[0] in pending)
    with work_session(root / "work", reserve + copies) as work_dir:
        scratch = work_dir / "scratch"
        scratch.mkdir()
        work = database.WorkingDatabases(snapshot / "databases", work_dir, identity, reserve)
        for item in plan["images"]:
            path = image_path(item)
            if path / "validate" in stages.completed:
                continue
            for tool in ("trivy", "grype"):
                if path / tool not in stages.completed:
                    database.check_freshness(identity, tool)
            context = stages.completed[path / "context"][0]
            build = stages.execute(path / "build", lambda folder, runner:
                                    build_image(item, root, context, folder, runner, reserve, policy))
            export = stages.execute(path / "export", lambda folder, runner:
                                    export_image(build, folder, runner, reserve))
            reports = {}
            for tool in TOOLS:
                reports[tool] = stages.execute(path / tool, lambda folder, runner:
                                               collect_report(tool, export, snapshot, work, scratch, folder, runner))
            stages.execute(path / "validate", lambda folder, _: validate_image(item, export, reports, folder, root))


def describe_status(root, plan, active):
    states = {}
    for stage in run_stages(plan):
        history = attempts(directory_path(root / stage))
        if history:
            current = attempt_result(history[-1])
            if active and not (history[-1] / "result.json").exists():
                current = {"status": "running"}
            states[str(stage)] = dict(current, attempt=len(history))
        else:
            states[str(stage)] = {"status": "pending"}

    def summarize(statuses):
        if all(status == "completed" for status in statuses):
            return "completed"
        for status in ("running", "failed", "interrupted"):
            if status in statuses:
                return status
        return "incomplete"

    images = {}
    for item in plan["images"]:
        path = image_path(item)
        images[str(path)] = summarize([states[str(path / stage)]["status"] for stage in IMAGE_STAGES])
    status = summarize([record["status"] for record in states.values()])
    if active and status == "completed":
        status = "running"
    elif not active and (root / SUMS).exists():
        stages = Stages(root, None, True, sha256(root / "run.json"), plan["reserve_bytes"])
        stage_list = run_stages(plan)
        stages.review(stage_list)
        verify_stage_outputs(plan, stages)
        verify_final_manifest(root, stages, stage_list)
    elif status == "completed":
        status = "incomplete"
    return {"run_id": plan["run_id"], "status": status, "active": active,
            "observed_utc": timestamp(), "images": images, "stages": states}
