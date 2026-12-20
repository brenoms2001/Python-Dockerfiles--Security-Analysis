"""Prepare, identify, and verify frozen vulnerability database snapshots."""

import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlparse

from . import commands
from .core import (attempts, check_space, manifest_entries, read_json, require, sha256, utc_now,
                   verify_attempt, verify_files, write_json)
from .validation import digest_value, object_value, sha256_bytes

GIB = 1024 ** 3
DEFAULT_MAX_AGE = 120
DATABASE_FILES = (
    "trivy/db/trivy.db", "trivy/db/metadata.json",
    "grype/6/vulnerability.db", "grype/6/import.json",
)
OPTIONAL_FILES = ("grype/6/last_update_check",)
OCI_EVIDENCE = ("trivy-db-oci-descriptor.json", "trivy-db-oci-manifest.json")
PILOT_EVIDENCE = (*OCI_EVIDENCE, "grype-db-status.json", "grype-config.yaml", "trivy-version.txt",
                  "grype-version.txt", "database-files-before.sha256", "database-integrity-after.txt")


def copy_files(source, destination, names):
    for name in names:
        origin = source / name
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, target)


def database_files(directory):
    names = DATABASE_FILES + tuple(name for name in OPTIONAL_FILES if (directory / name).exists())
    for name in names:
        path = directory / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0,
                f"Missing or empty snapshot file: {path}")
    return names


def import_snapshot(source, folder, reserve):
    if (source / "run.json").is_file():
        history = attempts(source / "database")
        require(history, f"No database snapshot was prepared in {source}")
        origin = history[-1]
        entries = verify_attempt(origin, sha256(source / "run.json"))
        evidence = tuple(name for name in (*OCI_EVIDENCE, "grype-db-status.json",
                                          "database.json", "grype-config.yaml") if name in entries)
        checksums = {name: entries[f"databases/{name}"] for name in database_files(origin / "databases")}
    else:
        origin = source
        pilot_checksums = manifest_entries(source / "metadata/database-files-before.sha256")
        entries = manifest_entries(source / "SHA256SUMS")
        evidence = tuple(f"metadata/{name}" for name in PILOT_EVIDENCE
                         if f"metadata/{name}" in entries)
        checksums = {}
        for name in database_files(source / "databases"):
            key = f"databases/{name}"
            require(key in entries and entries[key] == pilot_checksums.get(key),
                    f"Pilot manifests do not agree on {key}")
            checksums[name] = entries[key]
        verify_files(source, {f"databases/{name}": digest for name, digest in checksums.items()})

    verify_files(origin, {name: entries[name] for name in evidence})
    size = sum((origin / "databases" / name).stat().st_size for name in checksums)
    check_space(folder, reserve + 2 * size)
    copy_files(origin / "databases", folder / "databases", checksums)
    verify_files(folder / "databases", checksums)
    for name in evidence:
        destination = folder / "source-evidence" / Path(name).name
        destination.parent.mkdir(exist_ok=True)
        shutil.copyfile(origin / name, destination)
        verify_files(destination.parent, {destination.name: entries[name]})
    for name in OCI_EVIDENCE:
        artifact = folder / "source-evidence" / name
        if artifact.is_file():
            shutil.copyfile(artifact, folder / name)
    return {"mode": "reuse", "source": str(source), "source_snapshot": str(origin)}


def initialize_snapshot(folder, runner, reserve, scratch):
    check_space(folder, reserve + 12 * GIB)
    database = folder / "databases"
    descriptor = runner.run(
        "trivy-db-oci-descriptor", ["docker", "buildx", "imagetools", "inspect", "--format",
                                    "{{json .Manifest}}", f"{commands.TRIVY_DB_REPOSITORY}:2"],
        stdout=folder / OCI_EVIDENCE[0],
    )
    digest = digest_value(object_value(read_json(descriptor), "Trivy OCI descriptor").get("digest"),
                          "Trivy database OCI digest")
    manifest = runner.run(
        "trivy-db-oci-manifest", ["docker", "buildx", "imagetools", "inspect", "--raw",
                                  f"{commands.TRIVY_DB_REPOSITORY}@{digest}"],
        stdout=folder / OCI_EVIDENCE[1],
    )
    payload = manifest.read_bytes()
    require(digest in {sha256_bytes(payload), sha256_bytes(payload.removesuffix(b"\n"))},
            "Trivy database OCI manifest digest mismatch")
    modules = folder / "trivy-modules"
    modules.mkdir(mode=0o700)
    runner.run("trivy-db-download", commands.trivy_download(database / "trivy", digest, modules),
               env={"TMPDIR": scratch})
    runner.run("grype-db-update", commands.grype(folder) + ["-vv", "db", "update"],
               env={"TMPDIR": scratch, "GRYPE_DB_CACHE_DIR": str(database / "grype")})
    return {"mode": "initialize", "trivy_repository": commands.TRIVY_DB_REPOSITORY,
            "trivy_oci_digest": digest}


def prepare_snapshot(folder, runner, plan, reserve):
    age = plan["database"]["max_age_hours"]
    (folder / "grype-config.yaml").write_text(commands.grype_config(age), encoding="utf-8")
    (folder / "syft-config.yaml").write_text("check-for-app-update: false\n", encoding="utf-8")
    database = folder / "databases"
    with TemporaryDirectory(prefix="scratch-", dir=folder) as scratch:
        source = plan["database"].get("source")
        if source:
            origin = import_snapshot(Path(source), folder, reserve)
        else:
            origin = initialize_snapshot(folder, runner, reserve, scratch)
        names = database_files(database)
        before = {name: sha256(database / name) for name in names}
        trivy = object_value(read_json(database / "trivy/db/metadata.json"), "Trivy database metadata")
        require(trivy.get("Version") == 2, "Expected Trivy vulnerability database schema 2")
        for key in ("NextUpdate", "UpdatedAt", "DownloadedAt"):
            parse_time(trivy.get(key), f"Trivy {key}")
        prior_status = folder / "source-evidence/grype-db-status.json"
        if prior_status.is_file():
            policy = {"trivy": trivy, "grype": read_json(prior_status), "max_age_hours": age}
            display_expiration(policy)
            check_freshness(policy)
        status = runner.run(
            "grype-db-status", commands.grype(folder) + ["db", "status", "--output", "json"],
            stdout=folder / "grype-db-status.json",
            env={"TMPDIR": scratch, "GRYPE_DB_CACHE_DIR": str(database / "grype")},
        )
        verify_files(database, before)

    grype = object_value(read_json(status), "Grype database status")
    imported = object_value(read_json(database / "grype/6/import.json"), "Grype import record")
    require(grype.get("valid") is True and re.fullmatch(r"v6\.\d+\.\d+", str(grype.get("schemaVersion")))
            and grype.get("from") == imported.get("source") and imported.get("digest"),
            f"Invalid Grype database status or import record: {status}")
    checksum = parse_qs(urlparse(grype["from"]).query).get("checksum", [None])[0]
    identity = {"origin": origin, "max_age_hours": age, "trivy": trivy, "grype": grype,
                "grype_import": imported, "grype_archive_checksum": checksum, "files": before,
                "prepared_utc": utc_now().isoformat(), "trivy_java_db_used": False}
    if (folder / OCI_EVIDENCE[0]).is_file():
        identity["trivy_oci_descriptor"] = read_json(folder / OCI_EVIDENCE[0])
    if (folder / OCI_EVIDENCE[1]).is_file():
        identity["trivy_oci_manifest"] = read_json(folder / OCI_EVIDENCE[1])
    identity["expires_utc"] = {tool: deadline.isoformat() for tool, deadline in expiration(identity).items()}
    if not prior_status.is_file():
        display_expiration(identity)
    check_freshness(identity)
    write_json(folder / "database.json", identity)


def parse_time(value, label):
    try:
        result = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        result = None
    require(result is not None and result.tzinfo is not None, f"Invalid UTC timestamp for {label}: {value!r}")
    return result


def database_times(identity):
    return {"trivy": identity["trivy"]["UpdatedAt"], "grype": identity["grype"].get("built")}


def expiration(identity):
    limit = timedelta(hours=identity["max_age_hours"])
    return {name: parse_time(value, name).astimezone(timezone.utc) + limit
            for name, value in database_times(identity).items()}


def display_expiration(identity):
    deadlines = expiration(identity)
    dates = ", ".join(f"{tool}: {deadline.isoformat()}" for tool, deadline in deadlines.items())
    print(f"Vulnerability database expiration (UTC): {dates}; first deadline: "
          f"{min(deadlines.values()).isoformat()}", file=sys.stderr, flush=True)


def check_freshness(identity, tool=None, *, at=None):
    now = utc_now() if at is None else at
    for name, value in database_times(identity).items():
        if tool is not None and tool != name:
            continue
        age = now - parse_time(value, name)
        limit = identity["max_age_hours"]
        require(age >= timedelta(0), f"{name} database timestamp is in the future: {value}")
        deadline = (parse_time(value, name) + timedelta(hours=limit)).astimezone(timezone.utc)
        require(now <= deadline,
                 f"{name} database is stale: timestamp {value}, maximum age {limit} hours, "
                 f"expired at {deadline.isoformat()}. "
                "No database was refreshed. A different age policy or snapshot requires a new run.")


class WorkingDatabases:
    def __init__(self, snapshot, directory, identity, reserve):
        self.snapshot = snapshot
        self.directory = directory
        self.identity = identity
        self.reserve = reserve

    def entries(self, tool):
        return {name: digest for name, digest in self.identity["files"].items()
                if name.startswith(f"{tool}/")}

    def prepare(self, tool):
        cache = self.directory / tool
        if not cache.exists():
            entries = self.entries(tool)
            size = sum((self.snapshot / name).stat().st_size for name in entries)
            check_space(self.directory, self.reserve + size)
            copy_files(self.snapshot, self.directory, entries)
        self.verify(tool)
        return cache

    def verify(self, tool):
        verify_files(self.directory, self.entries(tool))
