"""Analyze the July 2025 Trivy reports and local evidence snapshots."""

import argparse
from collections import Counter, defaultdict
import ctypes
from datetime import date, datetime, timedelta, timezone
import errno
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from tempfile import mkdtemp


REPO = Path(__file__).resolve().parents[2]
INPUT_INDEX = Path(__file__).resolve().with_name("evidence_inputs.json")
BASELINE = "a813a577390e39e4ec456b1d208626e21f5185e4"
STUDY = "july-2025-trivy"
SCAN_DATE = date(2025, 7, 12)
T0 = "2026-07-23"
T1 = "2026-12-13"
TRACKER_DATE = date(2026, 12, 14)
KEV_VERSION = "2026.12.11"
KEV_DATE = date(2026, 12, 11)
KEV_CUTOFFS = (SCAN_DATE.isoformat(), T0, T1)
EPSS_DATES = tuple((date.fromisoformat(T0) + timedelta(weeks=week)).isoformat()
                   for week in range(21)) + (T1,)
PYTHON_VERSIONS = {
    "3.9": "3.9.23", "3.10": "3.10.18", "3.11": "3.11.13",
    "3.12": "3.12.11", "3.13": "3.13.5", "3.14-rc": "3.14.0b4",
}
VARIANT_OS = {
    "bookworm": ("debian", "12.11"),
    "bullseye": ("debian", "11.11"),
    "slim-bookworm": ("debian", "12.11"),
    "slim-bullseye": ("debian", "11.11"),
    "alpine3.21": ("alpine", "3.21.3"),
    "alpine3.22": ("alpine", "3.22.0"),
}
REPORT_PATHS = {f"{python}/{variant}/trivy-image.json"
                for python in PYTHON_VERSIONS for variant in VARIANT_OS}
ANALYTICAL_PATHS = {
    "profiles": "aggregated_summary/environmental_cve_profiles.json",
    "kev": "icfec2027/data/kev.json",
    "epss": "icfec2027/data/epss_timeseries.json",
    "tracker": "icfec2027/data/debian_tracker_subset.json",
}
DATA_FILES = {
    "diagnostics.json", "evidence_tables.json", "identifiers.jsonl",
    "inventory.json", "kernel_discrepancies.jsonl",
}
MANIFEST = "manifest.json"
INCOMPLETE_PREFIX = ".icfec-evidence-incomplete-"
RELEASES = ("bookworm", "bullseye")
SHORTLIST_IMAGES = ("3.12-bookworm", "3.12-slim-bookworm")
CLASSIFICATIONS = ("l2", "l3", "ssvc_automatable")
STATES = ("yes", "no", "unknown", "not_applicable")
COVERAGE_STATES = ("complete", "partial", "missing", "not_applicable")
TRACKER_STATES = ("open", "resolved", "undetermined")
TRACKER_URGENCIES = ("unimportant", "low", "medium", "high", "not yet assigned", "end-of-life")
MISSING_CLASSIFICATION = {
    "classification": "unknown", "coverage": "missing", "sources": [],
    "reason": "No classification record supplied",
}
FINDING_FIELDS = (
    "VulnerabilityID", "PkgName", "PkgID", "PkgIdentifier", "PkgPath",
    "InstalledVersion", "FixedVersion", "Status", "Layer", "DataSource", "VendorIDs",
)


def identifier_type(identifier):
    if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", identifier):
        return "cve"
    if re.fullmatch(r"TEMP-[0-9]{7}-[0-9A-F]{6}", identifier):
        return "debian_temp"
    return "unexpected"


def strict_json(raw):
    def unique_object(pairs):
        document = {}
        for key, value in pairs:
            if key in document:
                raise ValueError(f"Duplicate JSON object key: {key!r}")
            document[key] = value
        return document

    def finite_number(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError(f"Nonfinite JSON number: {value}")
        return number

    return json.loads(raw, object_pairs_hook=unique_object, parse_float=finite_number,
                      parse_constant=finite_number)


def iso_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError(f"Expected an ISO calendar date: {value!r}")
    return date.fromisoformat(value)


def timestamp(value):
    match = re.fullmatch(
        r"([0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])"
        r"(?:\.([0-9]+))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
        value if isinstance(value, str) else "",
    )
    if not match:
        raise ValueError(f"Expected a timezone-aware ISO timestamp: {value!r}")
    seconds, fraction, offset = match.groups()
    # Reports record nanoseconds; datetime comparisons only need microseconds.
    microseconds = (fraction or "").ljust(6, "0")[:6]
    return datetime.fromisoformat(f"{seconds}.{microseconds}{'+00:00' if offset == 'Z' else offset}")


def trusted_index():
    raw = INPUT_INDEX.read_bytes()
    document = strict_json(raw)
    indexed = document["inputs_sha256"]
    expected = set(ANALYTICAL_PATHS.values()) | {f"analyzed/{path}" for path in REPORT_PATHS}
    if (document["schema_version"] != 1 or document["source_revision"] != BASELINE
            or indexed.keys() != expected
            or any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in indexed.values())):
        raise ValueError("Invalid versioned July baseline checksum index")
    return indexed, sha256(raw).hexdigest()


def report_inventory(report):
    """Keep every package occurrence with its original section and row locator."""
    findings = defaultdict(list)
    for section_index, section in enumerate(report["Results"]):
        for row_index, finding in enumerate(section.get("Vulnerabilities", [])):
            identifier = finding["VulnerabilityID"]
            if not isinstance(identifier, str) or not identifier.strip():
                raise ValueError("Trivy vulnerability identifier must be a nonempty string")
            findings[identifier].append({
                "section_index": section_index,
                "row_index": row_index,
                "section": {key: section[key] for key in ("Class", "Type", "Target") if key in section},
                "package_finding": {key: finding[key] for key in FINDING_FIELDS if key in finding},
            })
    return dict(findings)


def validate_report(report, path, python, variant):
    image = f"{python}-{variant}"
    label = f"trivy-scan:{image}"
    created = timestamp(report["CreatedAt"])
    if (report["ArtifactName"] != label or report["ArtifactType"] != "container_image"
            or type(report["SchemaVersion"]) is not int or report["SchemaVersion"] != 2
            or created.date() != SCAN_DATE):
        raise ValueError(f"{path}: expected the July 12, 2025 Trivy image report for {image}")
    metadata = report["Metadata"]
    os = metadata["OS"]
    config = metadata["ImageConfig"]
    environment = config["config"]["Env"]
    if not isinstance(environment, list) or not all(isinstance(item, str) for item in environment):
        raise ValueError(f"{path}: invalid image configuration environment")
    actual_python = [item for item in environment if item.startswith("PYTHON_VERSION=")]
    if (config["os"], config["architecture"]) != ("linux", "amd64"):
        raise ValueError(f"{path}: expected linux/amd64 image configuration")
    sections = report["Results"]
    if not isinstance(sections, list) or any(not isinstance(section, dict) for section in sections):
        raise ValueError(f"{path}: invalid report results")
    os_types = {section.get("Type") for section in sections if section.get("Class") == "os-pkgs"}
    if ((os["Family"], os["Name"]) != VARIANT_OS[variant]
            or os_types != {os["Family"]}
            or actual_python != [f"PYTHON_VERSION={PYTHON_VERSIONS[python]}"]):
        raise ValueError(f"{path}: image label conflicts with OS metadata, report sections, or Python version")
    image_id = metadata["ImageID"]
    if (not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or metadata["RepoTags"] != [label]
            or metadata["RepoDigests"] != [f"trivy-scan@{image_id}"]
            or timestamp(config["created"]) > created):
        raise ValueError(f"{path}: inconsistent local image identity or creation timestamp")


def read_study(reports, profiles, read_input, *, canonical=False):
    report_paths = {path.relative_to(reports).as_posix(): path
                    for path in reports.rglob("trivy-image.json")}
    if canonical and report_paths.keys() != REPORT_PATHS:
        missing = sorted(REPORT_PATHS - report_paths.keys())
        extra = sorted(report_paths.keys() - REPORT_PATHS)
        raise ValueError(f"Canonical July report population mismatch: missing={missing}, extra={extra}")
    paths = {}
    for path in sorted(report_paths.values()):
        image = f"{path.parent.parent.name}-{path.parent.name}"
        if image in paths or len(path.relative_to(reports).parts) != 3:
            raise ValueError(f"Duplicate or misplaced July report for {image}: {path}")
        paths[image] = path
    if not paths or paths.keys() != profiles.keys():
        missing = sorted(profiles.keys() - paths.keys())
        extra = sorted(paths.keys() - profiles.keys())
        raise ValueError(f"Report/profile image mismatch: missing={missing}, extra={extra}")

    images, membership, image_ids = {}, defaultdict(dict), set()
    for image, path in sorted(paths.items()):
        report = read_input(path)
        validate_report(report, path, path.parent.parent.name, path.parent.name)
        findings = report_inventory(report)
        profile_counts = Counter(row["cve"] for row in profiles[image])
        report_counts = Counter({identifier: len(rows) for identifier, rows in findings.items()})
        if profile_counts != report_counts:
            mismatches = sorted(identifier for identifier in profile_counts.keys() | report_counts.keys()
                                if profile_counts[identifier] != report_counts[identifier])
            raise ValueError(f"{image}: July finding multiplicities differ from profiles: {mismatches}")
        metadata = report["Metadata"]
        if metadata["ImageID"] in image_ids:
            raise ValueError(f"{path}: duplicate July image identity")
        image_ids.add(metadata["ImageID"])
        release = next((release for release in RELEASES if image.endswith(f"-{release}")), None)
        images[image] = {
            "report": str(path),
            "artifact_name": report["ArtifactName"],
            "created_at": report["CreatedAt"],
            "os": metadata["OS"],
            "image_id": metadata["ImageID"],
            "repo_digests": metadata["RepoDigests"],
            "repo_tags": metadata["RepoTags"],
            "platform": "linux/amd64",
            "python_version": PYTHON_VERSIONS[path.parent.parent.name],
            "release": release,
            "identifiers": sorted(findings),
            "package_finding_count": sum(report_counts.values()),
        }
        for identifier, rows in findings.items():
            membership[identifier][image] = rows
    if canonical and not membership:
        raise ValueError("Canonical July study cannot have an empty identifier population")
    return images, membership


def kev_index(catalog):
    released = timestamp(catalog["dateReleased"]).date()
    if catalog["catalogVersion"] != KEV_VERSION or released != KEV_DATE:
        raise ValueError(f"Expected KEV catalog {KEV_VERSION}, released {KEV_DATE}")
    entries = catalog["vulnerabilities"]
    if not isinstance(entries, list) or type(catalog["count"]) is not int or len(entries) != catalog["count"]:
        raise ValueError("KEV catalog has a mismatched count or invalid vulnerabilities list")
    indexed = {}
    for row in entries:
        identifier = row["cveID"]
        added = iso_date(row["dateAdded"])
        if identifier_type(identifier) != "cve" or identifier in indexed:
            raise ValueError(f"Invalid or duplicate KEV CVE identifier: {identifier!r}")
        if added > released:
            raise ValueError(f"KEV dateAdded for {identifier} is after release of the catalog")
        indexed[identifier] = added
    return indexed


def kev_evidence(identifier, indexed):
    added = indexed.get(identifier)
    if identifier_type(identifier) != "cve":
        return {"date_added": None, "catalog_membership": "not_applicable",
                "date_added_at_or_before": dict.fromkeys(KEV_CUTOFFS, "not_applicable")}
    return {
        "date_added": added.isoformat() if added else None,
        "catalog_membership": "yes" if added else "no",
        "date_added_at_or_before": {
            cutoff: "yes" if added and added <= date.fromisoformat(cutoff) else "no"
            for cutoff in KEV_CUTOFFS
        },
    }


def validate_epss(snapshot):
    if not isinstance(snapshot, dict) or snapshot.keys() != set(EPSS_DATES):
        raise ValueError(f"EPSS must contain the exact frozen weekly schedule from {T0} through {T1}")
    for day, scores in snapshot.items():
        if not isinstance(scores, dict):
            raise ValueError(f"EPSS scores for {day} must be an object")
        for identifier, score in scores.items():
            if identifier_type(identifier) != "cve":
                raise ValueError(f"Invalid EPSS CVE identifier for {day}: {identifier!r}")
            if type(score) not in (int, float) or not 0 <= score <= 1:
                raise ValueError(f"Invalid EPSS score for {identifier} on {day}: {score!r}")


def tracker_index(snapshot):
    if not isinstance(snapshot, dict):
        raise ValueError("Debian Tracker snapshot must be an object")
    indexed = defaultdict(dict)
    for package, entries in snapshot.items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", package) or not isinstance(entries, dict):
            raise ValueError(f"Invalid Debian Tracker source package: {package!r}")
        for identifier, entry in entries.items():
            if not has_text(identifier) or not isinstance(entry, dict):
                raise ValueError(f"Invalid Debian Tracker entry for {package}: {identifier!r}")
            releases = entry.get("releases", {})
            if not isinstance(releases, dict):
                raise ValueError(f"Invalid Debian Tracker releases for {package}, {identifier}")
            for release, row in releases.items():
                validate_tracker_release(package, identifier, release, row)
            indexed[identifier][package] = entry
    return indexed


def validate_tracker_release(package, identifier, release, row):
    label = f"{package}, {identifier}, {release}"
    if not re.fullmatch(r"[a-z][a-z0-9-]*", release) or not isinstance(row, dict):
        raise ValueError(f"Invalid Debian Tracker release entry: {label}")
    if row.get("status") not in TRACKER_STATES:
        raise ValueError(f"Invalid Debian Tracker status: {label}")
    if "urgency" in row and row["urgency"] not in TRACKER_URGENCIES:
        raise ValueError(f"Invalid Debian Tracker urgency: {label}")
    for key in ("fixed_version", "nodsa"):
        if key in row and not has_text(row[key]):
            raise ValueError(f"Invalid Debian Tracker {key}: {label}")
    if "nodsa_reason" in row and ("nodsa" not in row or not isinstance(row["nodsa_reason"], str)):
        raise ValueError(f"Invalid Debian Tracker nodsa_reason: {label}")
    if "repositories" in row and (not isinstance(row["repositories"], dict)
                                  or not all(has_text(k) and has_text(v) for k, v in row["repositories"].items())):
        raise ValueError(f"Invalid Debian Tracker repository versions: {label}")


def release_status(source_entries, release):
    missing = []
    entries = {}
    for package, entry in sorted(source_entries.items()):
        release_entry = entry.get("releases", {}).get(release)
        if release_entry is None:
            missing.append(package)
        else:
            entries[package] = release_entry

    # Match the tracked precedence over available entries, recording coverage separately.
    non_resolved = [entry for entry in entries.values() if entry["status"] != "resolved"]
    if not entries:
        status = "missing_release"
    elif not non_resolved:
        status = "fixed"
    elif all(entry.get("urgency") == "unimportant" for entry in non_resolved):
        status = "unimportant"
    elif any("nodsa" in entry for entry in non_resolved):
        status = "no_dsa"
    else:
        status = "other"
    coverage = "missing" if not entries else "partial" if missing else "complete"
    return {"status": status, "coverage": coverage, "entries": entries, "missing_sources": missing}


def tracker_kernel_only(source_entries):
    if not source_entries:
        return "unknown"
    return "yes" if all(name.startswith("linux") for name in source_entries) else "no"


def image_kernel_only(findings):
    """Test whether every reported finding is for Debian's kernel-header binary."""
    missing = not findings
    for finding in findings:
        package_type = finding["section"].get("Type")
        package_name = finding["package_finding"].get("PkgName")
        if (package_type and package_type != "debian") or (package_name and package_name != "linux-libc-dev"):
            return "no"
        missing |= not package_type or not package_name
    return "unknown" if missing else "yes"


def has_text(value):
    return isinstance(value, str) and bool(value.strip())


def methodology_sources(methodology):
    if not isinstance(methodology, dict) or not all(has_text(methodology.get(key)) for key in ("name", "revision")):
        raise ValueError("Classification methodology requires a name and revision")
    predicates = methodology["predicates"]
    if not isinstance(predicates, dict) or predicates.keys() != set(CLASSIFICATIONS):
        raise ValueError("Classification methodology must specify all three independent predicates")
    indexed = {}
    artifact_hashes = {}
    for predicate, method in predicates.items():
        if not isinstance(method, dict):
            raise ValueError(f"Invalid classification methodology for {predicate}")
        cutoff = iso_date(method["evidence_as_of"])
        if not SCAN_DATE <= cutoff <= iso_date(T1):
            raise ValueError(f"Classification as-of date outside the July-to-t1 window: {predicate}")
        if not all(has_text(method.get(key)) for key in
                   ("adjudication_rule", "applicability_rule", "conflict_rule")):
            raise ValueError(f"Classification methodology must document decisions for {predicate}")
        sources = method["required_sources"]
        if not isinstance(sources, list) or not sources:
            raise ValueError(f"Classification methodology requires a source roster for {predicate}")
        required = classification_sources(sources, cutoff=cutoff)
        for name, revision, snapshot_date, provenance, digest in required.values():
            identity = (name, revision, snapshot_date, provenance)
            if artifact_hashes.setdefault(identity, digest) != digest:
                raise ValueError(f"Conflicting classification source SHA-256 for {identity!r}")
        indexed[predicate] = cutoff, required
    return indexed


def classification_sources(sources, *, cutoff=None):
    if not isinstance(sources, list):
        raise ValueError("Classification sources must be a list")
    indexed = {}
    for source in sources:
        fields = ("name", "snapshot_or_revision")
        if cutoff is not None:
            fields += ("snapshot_date", "provenance", "sha256")
        if not isinstance(source, dict) or any(not has_text(source.get(key)) for key in fields):
            raise ValueError("Invalid or incomplete classification source provenance")
        name = source["name"]
        if name in indexed:
            raise ValueError(f"Duplicate classification source name: {name}")
        if cutoff is not None:
            if not SCAN_DATE <= iso_date(source["snapshot_date"]) <= cutoff:
                raise ValueError(f"Classification source date outside the declared window: {name}")
            if not re.fullmatch(r"[0-9a-f]{64}", source["sha256"]):
                raise ValueError(f"Invalid classification source SHA-256: {name}")
        indexed[name] = tuple(source[key] for key in fields)
    return indexed


def classification_index(document, identifiers, *, publication=False):
    version = document.get("schema_version") if isinstance(document, dict) else None
    if type(version) is not int or version not in (1, 2) or not isinstance(document.get("records"), list):
        raise ValueError("Expected classification schema version 1 or 2 with a records list")
    if publication and version != 2:
        raise ValueError("Publication requires dated classification methodology and source provenance (schema 2)")
    roster = methodology_sources(document["methodology"]) if version == 2 else {}
    indexed = {}
    for row in document["records"]:
        if not isinstance(row, dict):
            raise ValueError("Classification record must be an object")
        identifier, predicate = row["identifier"], row["predicate"]
        key = (identifier, predicate)
        state, coverage, sources = row["classification"], row["coverage"], row["sources"]
        if not has_text(identifier) or identifier not in identifiers or predicate not in CLASSIFICATIONS or key in indexed:
            raise ValueError(f"Out-of-study identifier, unsupported predicate, or duplicate: {key}")
        if state not in STATES or coverage not in ("complete", "partial", "missing"):
            raise ValueError(f"Invalid classification or coverage for {key}")
        cutoff, required = roster.get(predicate, (None, {}))
        reviewed = classification_sources(sources, cutoff=cutoff)
        if bool(reviewed) != (coverage != "missing"):
            raise ValueError(f"Source provenance is inconsistent with {coverage} coverage for {key}")
        if roster:
            if (any(required.get(name) != source for name, source in reviewed.items())
                    or (coverage == "complete" and reviewed != required)):
                raise ValueError(f"Classification source review does not match declared methodology for {key}")
        if ((coverage == "missing" and state != "unknown")
                or (state in ("no", "not_applicable") and coverage != "complete")):
            raise ValueError(f"Classification {state} is incompatible with {coverage} coverage for {key}")
        if (publication or state in ("unknown", "not_applicable") or coverage != "complete") and not has_text(row.get("reason")):
            raise ValueError(f"A reason is required for {key}")
        indexed[key] = row
    return indexed


def build_records(membership, images, epss, kev, tracker, classifications):
    records = {}
    for identifier, image_rows in sorted(membership.items()):
        sources = tracker.get(identifier, {})
        records[identifier] = {
            "identifier": identifier,
            "identifier_type": identifier_type(identifier),
            "images": {
                image: {
                    "findings": rows,
                    "image_kernel_only": image_kernel_only(rows) if images[image]["release"] else "not_applicable",
                }
                for image, rows in sorted(image_rows.items())
            },
            "epss": {day: scores.get(identifier) for day, scores in sorted(epss.items())},
            "kev": kev_evidence(identifier, kev),
            "debian_tracker": {
                "source_packages": sorted(sources),
                "mapping_status": "mapped" if sources else "unmapped",
                "kernel_only": tracker_kernel_only(sources),
                "releases": {release: release_status(sources, release) for release in RELEASES},
            },
            "classifications": {
                predicate: classifications.get((identifier, predicate), MISSING_CLASSIFICATION)
                for predicate in CLASSIFICATIONS
            },
        }
    return records


def predicate_counts(states, source_coverage):
    counts = Counter(states)
    coverage = Counter(source_coverage)
    incomplete = counts["unknown"] or coverage["partial"] or coverage["missing"]
    return {
        "status": "unavailable" if counts["unknown"] else "available",
        "count": None if counts["unknown"] else counts["yes"],
        "membership_counts": {state: counts[state] for state in STATES},
        "source_coverage_counts": {state: coverage[state] for state in COVERAGE_STATES},
        "evidence_completeness": "incomplete" if incomplete else "complete",
    }


def classification_state(record, predicate):
    return record["classifications"][predicate]["classification"]


def evidence_union(record):
    states = {classification_state(record, predicate) for predicate in ("l2", "l3")}
    if "yes" in states:
        return "yes"
    if "unknown" in states:
        return "unknown"
    return "no" if "no" in states else "not_applicable"


def evidence_union_coverage(record):
    states = {record["classifications"][predicate]["coverage"] for predicate in ("l2", "l3")}
    if states == {"complete"}:
        return "complete"
    if states == {"missing"}:
        return "missing"
    return "partial"


def evidence_table(records, context=None):
    types = Counter(row["identifier_type"] for row in records)
    catalog_coverage = ["complete" if row["identifier_type"] == "cve" else "not_applicable" for row in records]
    return {
        **({"context": context} if context is not None else {}),
        "population": len(records),
        "identifier_types": {kind: types[kind] for kind in ("cve", "debian_temp", "unexpected")},
        **{predicate: predicate_counts(
            (classification_state(row, predicate) for row in records),
            (row["classifications"][predicate]["coverage"] for row in records),
        ) for predicate in CLASSIFICATIONS},
        "l2_or_l3": predicate_counts(map(evidence_union, records), map(evidence_union_coverage, records)),
        "l4_kev_catalog": predicate_counts((row["kev"]["catalog_membership"] for row in records), catalog_coverage),
        "kev_date_added_at_or_before": {
            day: predicate_counts((row["kev"]["date_added_at_or_before"][day] for row in records), catalog_coverage)
            for day in KEV_CUTOFFS
        },
        "epss_coverage": {
            day: dict(Counter("missing" if row["epss"][day] is None else "scored" for row in records))
            for day in (T0, T1)
        },
    }


def negate(state):
    return {"yes": "no", "no": "yes"}.get(state, state)


def release_filter(status, excluded):
    if status["coverage"] != "complete":
        return "unknown"
    return "no" if status["status"] == excluded else "yes"


def tracker_kernel_coverage(record):
    return "complete" if record["debian_tracker"]["mapping_status"] == "mapped" else "missing"


def diagnostics(image, release, records, context):
    statuses = [row["debian_tracker"]["releases"][release] for row in records]
    image_states = [row["images"][image]["image_kernel_only"] for row in records]
    release_coverage = [status["coverage"] for status in statuses]
    return {
        "context": context,
        "population": len(records),
        "release": release,
        "tracker_mapping": dict(Counter(row["debian_tracker"]["mapping_status"] for row in records)),
        "tracker_kernel_only": predicate_counts(
            (row["debian_tracker"]["kernel_only"] for row in records), map(tracker_kernel_coverage, records)),
        "image_kernel_only": predicate_counts(
            image_states, ("missing" if state == "unknown" else "complete" for state in image_states)),
        "release_status_on_available_entries": dict(Counter(status["status"] for status in statuses)),
        "release_coverage": dict(Counter(release_coverage)),
        "not_fixed_on_complete_release_evidence": predicate_counts(
            (release_filter(status, "fixed") for status in statuses), release_coverage),
        "not_unimportant_on_complete_release_evidence": predicate_counts(
            (release_filter(status, "unimportant") for status in statuses), release_coverage),
    }


def kernel_discrepancies(images, records):
    for image, info in sorted(images.items()):
        if not info["release"]:
            continue
        for identifier in info["identifiers"]:
            row = records[identifier]
            tracker_kernel = row["debian_tracker"]["kernel_only"]
            image_kernel = row["images"][image]["image_kernel_only"]
            if tracker_kernel != image_kernel or tracker_kernel == "unknown":
                yield {
                    "image": image, "identifier": identifier, "identifier_type": row["identifier_type"],
                    "comparison": "not_comparable" if "unknown" in (tracker_kernel, image_kernel) else "disagreement",
                    "tracker_kernel_only": tracker_kernel, "image_kernel_only": image_kernel,
                    "tracker_source_packages": row["debian_tracker"]["source_packages"],
                    "finding_package_names": sorted({
                        name for finding in row["images"][image]["findings"]
                        if (name := finding["package_finding"].get("PkgName"))
                    }),
                }


def shortlist(identifiers, records, release):
    retained = sorted(identifiers)
    stages = [{"stage": "inherited", **predicate_counts(["yes"] * len(retained), ["complete"] * len(retained)),
               "identifiers": retained, "removed_identifiers": []}]

    def release_coverage(row):
        return row["debian_tracker"]["releases"][release]["coverage"]

    rules = (
        ("l2_or_l3", evidence_union, evidence_union_coverage),
        ("not_tracker_kernel_only", lambda row: negate(row["debian_tracker"]["kernel_only"]), tracker_kernel_coverage),
        ("not_tracker_fixed", lambda row: release_filter(row["debian_tracker"]["releases"][release], "fixed"),
         release_coverage),
        ("not_tracker_unimportant",
         lambda row: release_filter(row["debian_tracker"]["releases"][release], "unimportant"), release_coverage),
    )
    for name, rule, coverage in rules:
        if retained is None:
            stages.append({
                "stage": name, "status": "unavailable", "count": None,
                "membership_counts": None, "source_coverage_counts": None, "evidence_completeness": "incomplete",
                "identifiers": None, "removed_identifiers": None, "unresolved_identifiers": None,
                "reason": "previous_stage_unavailable",
            })
            continue
        states = {identifier: rule(records[identifier]) for identifier in retained}
        summary = predicate_counts(states.values(), (coverage(records[identifier]) for identifier in retained))
        if stages[-1]["evidence_completeness"] == "incomplete":
            summary["evidence_completeness"] = "incomplete"
        unknown = [identifier for identifier, state in states.items() if state == "unknown"]
        if unknown:
            stages.append({
                "stage": name, **summary,
                "identifiers": None, "removed_identifiers": None,
                "reason": "required_evidence_unknown", "unresolved_identifiers": unknown,
            })
            retained = None
        else:
            retained = [identifier for identifier, state in states.items() if state == "yes"]
            stages.append({
                "stage": name, **summary, "identifiers": retained,
                "removed_identifiers": [identifier for identifier, state in states.items() if state != "yes"],
            })
    return stages


def validate_publication(records, shortlists):
    for predicate in CLASSIFICATIONS:
        incomplete = [
            row["identifier"] for row in records.values()
            if row["classifications"][predicate]["coverage"] != "complete"
            or classification_state(row, predicate) == "unknown"
        ]
        if incomplete:
            raise ValueError(f"Publication requires complete {predicate} classifications: "
                             f"{len(incomplete)} incomplete (first: {incomplete[0]})")
    for image, stages in shortlists.items():
        for stage in stages:
            if stage["status"] == "unavailable":
                raise ValueError(f"Publication shortlist unavailable: {image}, {stage['stage']}")


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")


def source_state():
    try:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True,
                                           stderr=subprocess.DEVNULL).strip()
        status = subprocess.check_output(["git", "--no-optional-locks", "status", "--porcelain=v1", "--untracked-files=all"],
                                         cwd=REPO, text=True, stderr=subprocess.DEVNULL).splitlines()
    except (OSError, subprocess.CalledProcessError):
        return {"revision": None, "working_tree_status": None}
    return {"revision": revision, "working_tree_status": status}


def verify_output(directory, *, manifest_digest=None, staged_for=None):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"Expected a result directory: {directory}")
    entries = {path.name: path for path in directory.iterdir()}
    if entries.keys() != DATA_FILES | {MANIFEST} or any(
        path.is_symlink() or not path.is_file() for path in entries.values()
    ):
        raise ValueError("Result directory does not have the exact expected regular file inventory")
    raw = entries[MANIFEST].read_bytes()
    if manifest_digest is not None and sha256(raw).hexdigest() != manifest_digest:
        raise ValueError("Manifest checksum mismatch")
    manifest = strict_json(raw)
    context, validation = manifest["context"], manifest["validation"]
    mode = manifest["mode"]
    indexed, index_digest = trusted_index()
    expected_status = "passed" if mode == "publication" else "not_requested"
    if (manifest["schema_version"] != 2 or manifest["exit_code"] != 0
            or manifest["output_directory_name"] != (staged_for or directory.resolve().name)
            or (staged_for is None and directory.resolve().name.startswith(INCOMPLETE_PREFIX))
            or mode not in ("partial", "publication") or context["mode"] != mode
            or context["study"] != STUDY or context["baseline_revision"] != BASELINE
            or manifest["input_index_sha256"] != index_digest or manifest["inputs_sha256"] != indexed
            or validation["canonical_inputs"] != "passed"
            or validation["report_profile_identifier_multiplicities"] != "passed"
            or validation["publication_requirements"] != expected_status
            or context["publication_validation"] != expected_status
            or (mode == "publication" and (context["required_evidence"] != "complete"
                                           or context["classification_provenance"] != "validated"))):
        raise ValueError("Manifest does not describe a completed canonical analysis for this directory")
    checksums = manifest["outputs_sha256"]
    if not isinstance(checksums, dict) or checksums.keys() != DATA_FILES:
        raise ValueError("Manifest does not checksum the exact expected data files")
    for name, digest in checksums.items():
        if sha256(entries[name].read_bytes()).hexdigest() != digest:
            raise ValueError(f"Output checksum mismatch: {name}")
    return manifest


def rename_noreplace(source, destination):
    if sys.platform != "linux":
        raise OSError(errno.ENOSYS, "Atomic no-replace publication requires Linux renameat2")
    try:
        renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise OSError(errno.ENOSYS, "Atomic no-replace publication requires libc renameat2") from error

    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    # Both paths are absolute; AT_FDCWD is ignored for absolute paths.
    at_fdcwd = -100
    rename_noreplace_flag = 1
    if renameat2(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination), rename_noreplace_flag) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), os.fspath(destination))


def publish_results(output, documents, streams, manifest):
    # Keep interrupted attempts under the reserved staging prefix for inspection.
    staging = Path(mkdtemp(prefix=INCOMPLETE_PREFIX, dir=output.parent))
    for name, document in documents.items():
        write_json(staging / name, document)
    for name, rows in streams.items():
        write_jsonl(staging / name, rows)
    manifest["outputs_sha256"] = {name: sha256((staging / name).read_bytes()).hexdigest() for name in sorted(DATA_FILES)}
    manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
    write_json(staging / MANIFEST, manifest)
    verify_output(staging, staged_for=output.name)
    rename_noreplace(staging, output)


def run(args, command):
    started = datetime.now(timezone.utc).isoformat()
    source = source_state()
    indexed, index_digest = trusted_index()
    input_paths = {}

    def read_input(path, key):
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != indexed[key]:
            raise ValueError(f"Input checksum differs from the preserved July baseline: {key}")
        input_paths[key] = str(path)
        return strict_json(raw)

    reports, output = args.reports.resolve(), args.output.resolve()
    paths = {name: getattr(args, name).resolve() for name in ANALYTICAL_PATHS}
    classification_path = args.classifications.resolve() if args.classifications is not None else None
    input_files = [*paths.values()] + ([classification_path] if classification_path else [])
    frozen_directories = [REPO, reports, *(path.parent for path in input_files)]
    if any(output.is_relative_to(directory) for directory in frozen_directories):
        raise ValueError("Output must be outside the repository and input directories")
    if args.output.is_symlink() or output.exists() or output.name.startswith(INCOMPLETE_PREFIX):
        raise ValueError("Output must be a new directory with a non-staging name")
    if args.tracker_date != TRACKER_DATE:
        raise ValueError(f"Expected the documented Debian Tracker snapshot date {TRACKER_DATE}")

    profiles = read_input(paths["profiles"], ANALYTICAL_PATHS["profiles"])
    images, membership = read_study(
        reports, profiles,
        lambda path: read_input(path, f"analyzed/{path.relative_to(reports).as_posix()}"), canonical=True,
    )
    catalog = read_input(paths["kev"], ANALYTICAL_PATHS["kev"])
    kev = kev_index(catalog)
    epss = read_input(paths["epss"], ANALYTICAL_PATHS["epss"])
    validate_epss(epss)
    tracker = tracker_index(read_input(paths["tracker"], ANALYTICAL_PATHS["tracker"]))
    if indexed.keys() != input_paths.keys():
        raise ValueError("The canonical input inventory was not fully verified")

    publication = args.mode == "publication"
    classifications, classification_input = {}, None
    if classification_path is not None:
        raw = classification_path.read_bytes()
        document = strict_json(raw)
        classifications = classification_index(document, membership, publication=publication)
        classification_input = {
            "path": str(classification_path), "sha256": sha256(raw).hexdigest(),
            "schema_version": document["schema_version"], "methodology": document.get("methodology"),
        }
    records = build_records(membership, images, epss, kev, tracker, classifications)
    image_rows = {image: [records[identifier] for identifier in info["identifiers"]]
                  for image, info in images.items()}
    shortlists = {
        image: shortlist(images[image]["identifiers"], records, images[image]["release"])
        for image in SHORTLIST_IMAGES
    }
    if publication:
        validate_publication(records, shortlists)
        if classification_input is None:
            raise ValueError("Publication requires a dated classification input")

    study_table = evidence_table(list(records.values()))
    methodology_validated = classification_input is not None and classification_input["schema_version"] == 2
    complete = (methodology_validated
                and all(study_table[predicate]["evidence_completeness"] == "complete" for predicate in CLASSIFICATIONS)
                and all(stages[-1]["evidence_completeness"] == "complete" for stages in shortlists.values()))
    context = {
        "study": STUDY, "baseline_revision": BASELINE, "mode": args.mode,
        "required_evidence": "complete" if complete else "incomplete",
        "classification_provenance": "validated" if methodology_validated else
        "unverified" if classification_input is not None else "missing",
        "publication_validation": "passed" if publication else "not_requested",
    }
    documents = {
        "inventory.json": {"context": context, "study_identifiers": list(records), "images": images},
        "evidence_tables.json": {
            "context": context, "study": {"context": context, **study_table},
            "images": {image: evidence_table(rows, context) for image, rows in image_rows.items()},
        },
        "diagnostics.json": {
            "context": context,
            "images": {
                image: {
                    "all_identifiers": diagnostics(image, info["release"], image_rows[image], context),
                    "strict_cves": diagnostics(image, info["release"], [
                        row for row in image_rows[image] if row["identifier_type"] == "cve"
                    ], context),
                }
                for image, info in images.items() if info["release"]
            },
            "shortlists": {image: [{"context": context, **stage} for stage in stages]
                           for image, stages in shortlists.items()},
        },
    }
    streams = {
        "identifiers.jsonl": (
            {"context": context, **row, "l2_or_l3": {
                "classification": evidence_union(row), "coverage": evidence_union_coverage(row),
            }}
            for row in records.values()
        ),
        "kernel_discrepancies.jsonl": ({"context": context, **row} for row in kernel_discrepancies(images, records)),
    }
    manifest = {
        "schema_version": 2, "mode": args.mode, "context": context,
        "output_directory_name": output.name,
        "command": command, "working_directory": str(Path.cwd()),
        "started_utc": started, "exit_code": 0,
        "source": source, "analysis_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "inputs_sha256": indexed, "input_paths": input_paths, "input_index_sha256": index_digest,
        "classification_input": classification_input,
        "snapshots": {
            "freshness_policy": "Frozen inputs only; no refresh",
            "trivy": {"report_date": SCAN_DATE.isoformat(), "documented_version": "0.64.1",
                      "image_config_platform": "linux/amd64", "database_identity": None,
                      "upstream_registry_manifest_identity": None},
            "kev": {"catalog_version": catalog["catalogVersion"], "date_released": catalog["dateReleased"],
                    "date_added_cutoffs": KEV_CUTOFFS},
            "epss": {"dates": EPSS_DATES, "t0": T0, "t1": T1},
            "debian_tracker": {"snapshot_date": args.tracker_date.isoformat(), "date_provenance": "documented"},
        },
        "validation": {"canonical_inputs": "passed", "report_profile_identifier_multiplicities": "passed",
                       "publication_requirements": context["publication_validation"]},
    }
    publish_results(output, documents, streams, manifest)


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if arguments and arguments[0] == "verify":
        parser = argparse.ArgumentParser(description="Verify a completed July evidence analysis")
        parser.add_argument("directory", type=Path)
        parser.add_argument("--manifest-sha256")
        args = parser.parse_args(arguments[1:])
        try:
            verify_output(args.directory, manifest_digest=args.manifest_sha256)
        except (ValueError, KeyError, TypeError, OSError) as error:
            parser.exit(2, f"Evidence output verification failed: {error}\n")
        print("Evidence output inventory and checksums verified")
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", required=True, type=Path, help="July Trivy report root")
    parser.add_argument("--profiles", required=True, type=Path)
    parser.add_argument("--kev", required=True, type=Path)
    parser.add_argument("--epss", required=True, type=Path)
    parser.add_argument("--tracker", required=True, type=Path)
    parser.add_argument("--tracker-date", required=True, type=iso_date)
    parser.add_argument("--classifications", type=Path)
    parser.add_argument("--output", required=True, type=Path, help="New directory outside frozen inputs")
    parser.add_argument("--mode", choices=("partial", "publication"), default="partial")
    args = parser.parse_args(arguments)
    try:
        run(args, [sys.executable, sys.argv[0], *arguments])
    except (ValueError, KeyError, TypeError, OSError) as error:
        parser.exit(2, f"Evidence analysis failed: {error}\n")


if __name__ == "__main__":
    main()
