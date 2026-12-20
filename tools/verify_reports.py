#!/usr/bin/env python3
"""Verify the December 2026 v1 reports-only dataset without collector dependencies."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys


DATASET_ID = "python-containers-december-2026-reconstruction"
VERSION = "1.0.0"
CATALOG_SHA256 = "fe5838e3f193b531066143c14b9c5b97db8017fb2cf174a04865b0b4315656cf"
RECORDED_HEAD = "4dc1479556ebb5ec560905e992c2a1fa9e793fa8"
PRESERVED_SOURCE = "5fb40818cd95164edb48c9cf5cbc84b9145f611b"
PLATFORM = "linux/amd64"
TOOLS = ("trivy", "grype", "syft")
RUNS = (
    "20261218T222041Z.1dvtqt7s", "20261219T021149Z.z1omjnob",
    "20261219T035425Z.hgy5f9wq", "20261219T110321Z.epudp6rj",
    "20261219T134116Z.yur5spzy",
)
SOURCE_GROUPS = {RECORDED_HEAD: list(RUNS[:2]), PRESERVED_SOURCE: list(RUNS[2:])}
PYTHON_VERSIONS = dict(zip(
    ("3.9", "3.10", "3.11", "3.12", "3.13", "3.14-rc"),
    ("3.9.23", "3.10.18", "3.11.13", "3.12.11", "3.13.5", "3.14.0b4"),
))
VARIANTS = ("alpine3.21", "alpine3.22", "bookworm", "bullseye", "slim-bookworm", "slim-bullseye")
REPRESENTATIVE = {("3.9", "bookworm"), ("3.9", "slim-bullseye"), ("3.14-rc", "alpine3.22")}
DOCKERFILE_EVIDENCE = ("base_provenance", "build_dockerfile", "context_input",
                       "apt_security_verification", "preserved_original", "transformation_diff")
APT_RETRY = "bullseye-apt-validation.hgxto_vi"
APT_INPUTS = tuple(
    f"{APT_RETRY}/{variant}/{name}"
    for variant in ("bullseye", "slim-bullseye")
    for name in ("Dockerfile.apt-validation-download", "validation-download.diff")
)
APT_METADATA = (
    "bullseye-apt-validation.3ekrt1zu/validation-plan.json",
    f"{APT_RETRY}/validation-plan.json",
    f"{APT_RETRY}/execution-input-policy.json",
    f"{APT_RETRY}/EXECUTION-INPUT-SHA256SUMS",
    *APT_INPUTS,
)
SHA256 = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def relative_path(name):
    path = PurePosixPath(name)
    require(path.parts and not path.is_absolute() and ".." not in path.parts
            and path.as_posix() == name and not any(c in name for c in "\\\t\r\n"),
            f"Unsafe package path: {name!r}")
    return name


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON object key")
        result[key] = value
    return result


def reject_constant(token):
    raise ValueError(f"Invalid JSON numeric constant: {token}")


def raise_walk_error(error):
    raise error


def json_bytes(payload):
    return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_members,
                      parse_constant=reject_constant)


def checksum_entries(payload):
    entries = {}
    for line in payload.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        require(separator and SHA256.fullmatch(digest), "Invalid SHA-256 manifest entry")
        name = relative_path(name)
        require(name not in entries, f"Duplicate manifest entry: {name}")
        entries[name] = digest
    require(entries, "Empty SHA-256 manifest")
    return entries


def catalog_records(catalog):
    """Return the catalog-bound files distributed in this package profile."""
    yield catalog["audit_report"]
    for run in catalog["runs"]:
        yield run["run_plan"]
        yield run["database_identity"]
    for item in catalog["configurations"]:
        provenance = item["dockerfile_provenance"]
        yield from (provenance[key] for key in DOCKERFILE_EVIDENCE if key in provenance)
        yield item["final_validation"]
        for tool in TOOLS:
            yield item["artifacts"][tool]
            yield item["report_evidence"][tool]["validation"]
    for support in catalog["supporting_evidence"]:
        if support["role"] == "apt_validation_only":
            yield support["summary"]


def owner(label, variant):
    if variant.startswith("alpine"):
        return RUNS[0]
    if variant.endswith("bullseye"):
        return RUNS[2]
    if variant == "slim-bookworm":
        return RUNS[4]
    return RUNS[1] if label == "3.9" else RUNS[3]


def catalog_matrix(catalog):
    require(catalog["dataset_id"] == DATASET_ID and catalog["schema_version"] == 1
            and catalog["platform"] == PLATFORM and catalog["artifact_path_base"] == "experiments_root",
            "Unsupported collection catalog")
    expected = {(label, variant) for label in PYTHON_VERSIONS for variant in VARIANTS}
    seen, report_paths = set(), set()
    for item in catalog["configurations"]:
        label, variant = key = item["python_label"], item["os_variant"]
        require(key in expected and key not in seen and item["platform"] == PLATFORM
                and item["python_version_built"] == PYTHON_VERSIONS[label] and item["run_id"] == owner(*key),
                f"Unexpected or duplicate authoritative configuration: {key}")
        seen.add(key)
        for tool in TOOLS:
            path = relative_path(item["artifacts"][tool]["path"])
            stage = PurePosixPath(item["stages"][tool]["path"])
            require(stage.parent.as_posix() == f"{item['run_id']}/images/{label}/{variant}/{tool}"
                    and path == (stage / f"{tool}.json").as_posix() and path not in report_paths,
                    f"Unexpected or repeated report path: {path}")
            report_paths.add(path)
    require(seen == expected and len(report_paths) == 108, "Incomplete configuration or report coverage")


def verify_native_report(tool, native, item, run, plan, database, record):
    identity = item["image_identity"]
    expected_config = identity["config_digest"]
    expected_layers = identity["diff_ids"]
    evidence = item["report_evidence"][tool]
    original_input = str(PurePosixPath(plan["output_parent"]) / item["artifacts"]["archive"]["path"])
    path = record["path"]
    if tool == "trivy":
        require(native["SchemaVersion"] == evidence["schema_version"] == 2
                and native["ArtifactType"] == "container_image" and isinstance(native["Results"], list),
                f"Invalid Trivy report structure: {path}")
        target = native["Metadata"]
        source, image_id, version = native["ArtifactName"], target["ImageID"], native["Trivy"]["Version"]
        config = target["ImageConfig"]
        require(target["DiffIDs"] == expected_layers and target["Reference"] == identity["tag"],
                f"Trivy layer or tag mismatch: {path}")
    else:
        descriptor = native["descriptor"]
        require(native["source"]["type"] == "image" and descriptor["name"] == tool,
                f"Invalid {tool} report structure: {path}")
        version = descriptor["version"]
        if tool == "grype":
            target = native["source"]["target"]
            status = descriptor["db"]["status"]
            require(evidence["schema_version"] is None and isinstance(native["matches"], list)
                    and status["valid"] is True and all(
                        status[key] == database["grype"][key] for key in ("built", "schemaVersion", "from")
                    ), f"Grype structure or database identity mismatch: {path}")
        else:
            target = native["source"]["metadata"]
            require(native["schema"]["version"] == evidence["schema_version"] == "16.1.13"
                    and isinstance(native["artifacts"], list), f"Invalid Syft report structure: {path}")
        source, image_id = target["userInput"], target["imageID"]
        config_bytes = base64.b64decode(target["config"], validate=True)
        require("sha256:" + hashlib.sha256(config_bytes).hexdigest() == expected_config,
                f"Embedded configuration digest mismatch: {path}")
        config = json_bytes(config_bytes)
        require((target["os"], target["architecture"]) == ("linux", "amd64"),
                f"Unexpected scanner platform: {path}")
    require((config["os"], config["architecture"]) == ("linux", "amd64")
            and config["rootfs"]["diff_ids"] == expected_layers
            and source == original_input and image_id == expected_config
            and version == evidence["version"] == run["scanner_versions"][tool],
            f"Report image, source, platform, or scanner identity mismatch: {path}")


def verify(root):
    files = set()
    for folder, dirs, names in os.walk(root, onerror=raise_walk_error):
        for name in dirs + names:
            path = Path(folder) / name
            require(not path.is_symlink(), f"Symlink in package: {path.relative_to(root)}")
        for name in names:
            path = Path(folder) / name
            require(path.is_file(), f"Non-regular package file: {path.relative_to(root)}")
            files.add(relative_path(path.relative_to(root).as_posix()))
    manifest = checksum_entries((root / "SHA256SUMS").read_bytes())
    require(files == set(manifest) | {"SHA256SUMS"} and "SHA256SUMS" not in manifest,
            "Package file inventory differs from SHA256SUMS")

    checked = set()

    def read(name):
        name = relative_path(name)
        raw = (root / name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == manifest.get(name), f"SHA-256 mismatch: {name}")
        checked.add(name)
        return raw

    raw_catalog = read("collection-catalog.json")
    require(manifest["collection-catalog.json"] == CATALOG_SHA256, "Unexpected canonical catalog SHA-256")
    catalog = json_bytes(raw_catalog)
    catalog_matrix(catalog)
    descriptor = json_bytes(read("package.json"))
    require(descriptor["schema_version"] == 1 and descriptor["dataset_id"] == DATASET_ID
            and descriptor["dataset_version"] == VERSION and descriptor["profile"] == "reports-only"
            and descriptor["platform"] == PLATFORM and descriptor["canonical_catalog_sha256"] == CATALOG_SHA256
            and descriptor["recorded_git_head"] == RECORDED_HEAD
            and descriptor["collector_source_groups"] == SOURCE_GROUPS
            and descriptor["authoritative_configurations"] == 36
            and descriptor["native_reports"] == dict.fromkeys(TOOLS, 36)
            and re.fullmatch(r"[0-9a-f]{40}", descriptor["handoff_code_commit"]),
            "Package descriptor does not match the supported release")

    bindings = {}
    for record in catalog_records(catalog):
        name = relative_path(record["path"])
        require(name not in bindings and manifest.get(name) == record["sha256"]
                and (root / name).stat().st_size == record["size_bytes"],
                f"Missing, duplicate, or mismatched catalog artifact: {name}")
        bindings[name] = record
    require(set(manifest) == set(bindings) | set(APT_METADATA)
            | {"collection-catalog.json", "package.json", "DATA_ACCESS.md"},
            "Package inventory is outside the reports-only profile")

    runs = {}
    require(tuple(run["run_id"] for run in catalog["runs"]) == RUNS, "Unexpected run selection")
    for run in catalog["runs"]:
        plan = json_bytes(read(run["run_plan"]["path"]))
        database = json_bytes(read(run["database_identity"]["path"]))
        require(plan["run_id"] == run["run_id"] and plan["platform"] == PLATFORM
                and plan["collector_sha256"] == run["collector_sha256"]
                and database["files"] == run["database_file_hashes"], "Run or database evidence mismatch")
        runs[run["run_id"]] = (run, plan, database)

    apt_manifest = checksum_entries(read(f"{APT_RETRY}/EXECUTION-INPUT-SHA256SUMS"))
    require({f"{APT_RETRY}/{name}": digest for name, digest in apt_manifest.items()}
            == {name: manifest[name] for name in APT_INPUTS}, "APT retry input evidence mismatch")
    representative = []
    for item in catalog["configurations"]:
        run, plan, database = runs[item["run_id"]]
        for tool in TOOLS:
            record = item["artifacts"][tool]
            native = json_bytes(read(record["path"]))
            verify_native_report(tool, native, item, run, plan, database, record)
        key = (item["python_label"], item["os_variant"])
        if key in REPRESENTATIVE:
            representative.append(key)
    for name in sorted(set(manifest) - checked):
        read(name)
    require(set(representative) == REPRESENTATIVE, "Missing representative report triplet")
    return descriptor, representative


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_root", type=Path, help="extracted directory containing SHA256SUMS")
    args = parser.parse_args()
    try:
        descriptor, representative = verify(args.dataset_root.resolve(strict=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    for label, variant in representative:
        print(f"Verified representative triplet: {label}/{variant}")
    print(f"PASS: {descriptor['dataset_id']} {descriptor['dataset_version']}; "
          "36 authoritative configurations and 108 reports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
