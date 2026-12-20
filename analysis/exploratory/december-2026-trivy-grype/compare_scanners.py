#!/usr/bin/env python3
"""Compare primary CVEs in the verified December 2026 Trivy and Grype reports."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from itertools import product
import json
from pathlib import Path
import platform
import re
import subprocess
import sys


DATASET = "python-containers-december-2026-reconstruction"
LABELS = ("3.9", "3.10", "3.11", "3.12", "3.13", "3.14-rc")
VARIANTS = ("alpine3.21", "alpine3.22", "bookworm", "bullseye", "slim-bookworm", "slim-bullseye")
SCANNERS = ("trivy", "grype")
RANKED = ("Critical", "High", "Medium", "Low", "Negligible")
BASE_SEVERITIES = (*RANKED, "Unknown", "Missing")
STANDARD_LABELS = {severity.casefold(): severity for severity in BASE_SEVERITIES}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
IMAGE_FIELDS = ("image", "python_label", "python_version_built", "os_variant")
TOTAL_FIELDS = (
    "trivy_cve_count", "grype_cve_count", "shared_cve_count",
    "trivy_exclusive_cve_count", "grype_exclusive_cve_count", "union_cve_count",
)
SEVERITY_FIELDS = (
    "trivy_cve_count", "grype_cve_count", "shared_trivy_severity_count",
    "shared_grype_severity_count", "shared_same_severity_count",
    "trivy_exclusive_cve_count", "grype_exclusive_cve_count",
)
CONFLICT_FIELDS = ("trivy_severity_conflict_count", "grype_severity_conflict_count")
DETAIL_FIELDS = (
    "present", "severity", "original_severity_counts", "missing_severity_field_count",
    "native_match_count", "severity_conflict",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def verified_bytes(root, reference):
    relative = Path(reference["path"])
    path = (root / relative).resolve()
    require(not relative.is_absolute() and path.is_relative_to(root), f"Invalid path: {relative}")
    data = path.read_bytes()
    require(len(data) == reference["size_bytes"], f"Size mismatch: {relative}")
    require(sha256(data).hexdigest() == reference["sha256"], f"SHA-256 mismatch: {relative}")
    return data


def verified_json(root, reference):
    return json.loads(verified_bytes(root, reference))


def image_fields(entry):
    return {
        "image": f"{entry['python_label']}/{entry['os_variant']}",
        **{key: entry[key] for key in IMAGE_FIELDS[1:]},
    }


def catalog_entries(catalog):
    require(catalog["dataset_id"] == DATASET and catalog["schema_version"] == 1
            and catalog["artifact_path_base"] == "experiments_root"
            and catalog["platform"] == "linux/amd64", "Unexpected catalog identity or schema")
    entries = catalog["configurations"]
    keys = [(entry["python_label"], entry["os_variant"]) for entry in entries]
    require(Counter(keys) == Counter(product(LABELS, VARIANTS)), "Invalid 6 × 6 image coverage")
    require(all(entry["platform"] == catalog["platform"] for entry in entries), "Platform mismatch")
    for identity in ("config_digest", "archive_sha256"):
        require(len({entry["image_identity"][identity] for entry in entries}) == len(entries),
                f"Repeated image {identity}")
    paths = set()
    for entry in entries:
        for scanner in SCANNERS:
            stages = entry["stages"][scanner]
            report = Path(entry["artifacts"][scanner]["path"])
            owner = Path(entry["run_id"], "images", entry["python_label"], entry["os_variant"], scanner)
            require(report.parent == owner / stages["attempt"] == Path(stages["path"])
                    and report.name == f"{scanner}.json" and report not in paths,
                    f"Invalid or duplicate report ownership: {report}")
            paths.add(report)
    return sorted(entries, key=lambda entry: (
        VARIANTS.index(entry["os_variant"]), LABELS.index(entry["python_label"]),
    ))


def recorded_runs(root, catalog, entries):
    runs = {}
    for run in catalog["runs"]:
        run_id = run["run_id"]
        require(run_id not in runs, f"Duplicate catalog run: {run_id}")
        database = verified_json(root, run["database_identity"])
        require(database["files"] == run["database_file_hashes"], f"Database identity mismatch: {run_id}")
        runs[run_id] = {
            "source_revision": run["source_revision"],
            "source_working_tree_status": verified_bytes(root, run["source_working_tree_status"]).decode(),
            "source_working_tree_status_reference": run["source_working_tree_status"],
            "database_identity_reference": run["database_identity"],
            "database_identity": database,
            "scanner_versions": {scanner: run["scanner_versions"][scanner] for scanner in SCANNERS},
            "authoritative_configurations": run["authoritative_configurations"],
        }
    require(Counter(entry["run_id"] for entry in entries) ==
            Counter({key: run["authoritative_configurations"] for key, run in runs.items()}),
            "Authoritative run counts do not match the selected entries")
    return runs


def snapshots_and_findings(root, entry, run, final_validation, scanner):
    reference = entry["artifacts"][scanner]
    evidence = entry["report_evidence"][scanner]
    identity = entry["image_identity"]
    archive = entry["artifacts"]["archive"]
    validation = verified_json(root, evidence["validation"])
    stage = verified_json(root, entry["stages"][scanner]["result"])
    require(stage["status"] == "completed" and validation["tool"] == scanner
            and validation["version"] == evidence["version"] == run["scanner_versions"][scanner]
            and validation["schema_version"] == evidence["schema_version"]
            and validation["archive_sha256"] == archive["sha256"] == identity["archive_sha256"]
            and validation["config_digest"] == identity["config_digest"]
            and validation["report_bytes"] == reference["size_bytes"]
            and validation["input"].endswith("/" + archive["path"])
            and final_validation["reports"][scanner] == dict(
                validation, report=Path(reference["path"]).relative_to(entry["run_id"]).as_posix(),
            ), f"Inconsistent validation evidence: {reference['path']}")

    journal = [json.loads(line) for line in verified_bytes(root, evidence["journal"]).splitlines()]
    finished = [event for event in journal if event["event"] == "finished"]
    require(len(finished) == 1 and finished[0]["exit_code"] == 0, f"Scan did not succeed: {reference['path']}")
    command = finished[0]
    database = run["database_identity"]
    source_time = database["trivy"]["UpdatedAt"] if scanner == "trivy" else database["grype"]["built"]
    for field in ("launch_utc", "launch_confirmed_utc"):
        launch = datetime.fromisoformat(command[field])
        require(command[field] == evidence[field] and datetime.fromisoformat(source_time)
                <= launch <= datetime.fromisoformat(database["expires_utc"][scanner]),
                f"Invalid recorded {field}: {reference['path']}")

    report = verified_json(root, reference)
    if scanner == "trivy":
        require(report["SchemaVersion"] == evidence["schema_version"]
                and report["Trivy"]["Version"] == evidence["version"]
                and report["Metadata"]["DiffIDs"] == identity["diff_ids"]
                and report["Metadata"]["ImageID"] == identity["config_digest"]
                and report["ArtifactName"] == validation["input"],
                f"Trivy report identity mismatch: {reference['path']}")
        findings = (finding for result in report["Results"] for finding in (result.get("Vulnerabilities") or []))
        id_key, severity_key = "VulnerabilityID", "Severity"
        configuration = None  # Trivy's effective flags and environment are in the command journal.
    else:
        target = report["source"]["target"]
        descriptor = report["descriptor"]
        status = descriptor["db"]["status"]
        require(descriptor["version"] == evidence["version"]
                and [layer["digest"] for layer in target["layers"]] == identity["diff_ids"]
                and target["imageID"] == identity["config_digest"]
                and target["userInput"] == validation["input"]
                and all(status[key] == database["grype"][key] for key in ("schemaVersion", "built", "from", "valid")),
                f"Grype report or database identity mismatch: {reference['path']}")
        findings = (match["vulnerability"] for match in report["matches"])
        id_key, severity_key = "id", "severity"
        configuration = descriptor["configuration"]

    by_cve = defaultdict(Counter)
    excluded = Counter()
    raw_labels = set()
    missing_fields = Counter()
    finding_count = 0
    for finding in findings:
        identifier = finding[id_key]
        value = finding.get(severity_key)
        require(value is None or isinstance(value, str), f"Invalid severity: {reference['path']}")
        raw_labels.add(value)
        finding_count += 1
        if CVE.fullmatch(identifier):
            by_cve[identifier][value] += 1
            if severity_key not in finding:
                missing_fields[identifier] += 1
        else:
            excluded[identifier] += 1
    primary_count = sum(counts.total() for counts in by_cve.values())
    require(primary_count + excluded.total() == finding_count, f"Finding accounting: {reference['path']}")
    provenance = {
        "report": reference, "catalog_report_evidence": evidence, "collector_stage_result": stage,
        "recorded_command": command, "grype_report_configuration": configuration,
        "native_findings": finding_count, "primary_cve_findings": primary_count,
        "distinct_primary_cves": len(by_cve), "non_cve_findings_excluded": excluded.total(),
        "distinct_non_cve_primary_ids_excluded": len(excluded),
        "native_severity_labels": sorted(raw_labels, key=raw_label_key),
    }
    return by_cve, missing_fields, provenance


def raw_label_key(value):
    return (value is not None, value or "")


def category(value):
    if value is None or not value.strip():
        return "Missing"
    return STANDARD_LABELS.get(value.strip().casefold(), value)


def resolve_severity(counts):
    categories = {category(value) for value in counts}
    chosen = next((severity for severity in RANKED if severity in categories), None)
    if chosen is None:
        unranked = categories.difference(BASE_SEVERITIES)
        require(len(unranked) <= 1, f"No native ranking for competing severities: {sorted(unranked)}")
        chosen = next(iter(unranked), "Unknown" if "Unknown" in categories else "Missing")
    return chosen, len(categories) > 1


def compare_image(metadata, findings, missing_fields):
    cv_es = set().union(*(findings[scanner] for scanner in SCANNERS))
    for cve_id in sorted(cv_es):
        present = [scanner for scanner in SCANNERS if cve_id in findings[scanner]]
        classification = "shared" if len(present) == 2 else f"{present[0]}_exclusive"
        row = dict(metadata, cve_id=cve_id, classification=classification)
        for scanner in SCANNERS:
            counts = findings[scanner].get(cve_id, Counter())
            chosen, conflict = resolve_severity(counts) if counts else ("", False)
            originals = [{"severity": value, "count": counts[value]}
                         for value in sorted(counts, key=raw_label_key)]
            fields = (int(bool(counts)), chosen, json.dumps(originals, ensure_ascii=False),
                      missing_fields[scanner][cve_id], counts.total(), int(conflict))
            row.update({f"{scanner}_{field}": value for field, value in zip(DETAIL_FIELDS, fields, strict=True)})
        yield row


def summarize_image(metadata, details, severities):
    classifications = Counter(row["classification"] for row in details)
    total = dict(metadata)
    for scanner in SCANNERS:
        total[f"{scanner}_cve_count"] = sum(row[f"{scanner}_present"] for row in details)
        total[f"{scanner}_severity_conflict_count"] = sum(row[f"{scanner}_severity_conflict"] for row in details)
        total[f"{scanner}_exclusive_cve_count"] = classifications[f"{scanner}_exclusive"]
    total["shared_cve_count"] = classifications["shared"]
    total["union_cve_count"] = len(details)

    counts = Counter((scanner, row[f"{scanner}_severity"], row["classification"])
                     for row in details for scanner in SCANNERS if row[f"{scanner}_present"])
    pairs = Counter((row["trivy_severity"], row["grype_severity"])
                    for row in details if row["classification"] == "shared")
    severity_rows = []
    for severity in severities:
        row = dict(metadata, severity=severity, shared_same_severity_count=pairs[severity, severity])
        for scanner in SCANNERS:
            shared = counts[scanner, severity, "shared"]
            exclusive = counts[scanner, severity, f"{scanner}_exclusive"]
            row[f"{scanner}_cve_count"] = shared + exclusive
            row[f"shared_{scanner}_severity_count"] = shared
            row[f"{scanner}_exclusive_cve_count"] = exclusive
        severity_rows.append(row)
    agreement_rows = [dict(metadata, trivy_severity=trivy, grype_severity=grype,
                           shared_cve_count=pairs[trivy, grype])
                      for trivy, grype in product(severities, repeat=2)]
    return total, severity_rows, agreement_rows


def summarize_variant(variant, totals, severity_rows):
    row = {"os_variant": variant, "image_count": len(totals)}
    for field in (*TOTAL_FIELDS, *CONFLICT_FIELDS):
        values = [total[field] for total in totals]
        row[f"{field}_sum"] = sum(values)
        row[f"{field}_mean"] = f"{sum(values) / len(values):.3f}"
        row[f"{field}_min"] = min(values)
        row[f"{field}_max"] = max(values)
    same = sum(severity["shared_same_severity_count"] for severity in severity_rows)
    row["shared_same_severity_count_sum"] = same
    row["shared_same_severity_percent"] = percent(same, row["shared_cve_count_sum"])
    row["shared_union_percent"] = percent(row["shared_cve_count_sum"], row["union_cve_count_sum"])
    return row


def percent(numerator, denominator):
    return f"{100 * numerator / denominator:.2f}" if denominator else ""


def validate_image(metadata, findings, missing_fields, details, total, severity_rows, agreement_rows, severities):
    image = metadata["image"]
    observed_ids = [row["cve_id"] for row in details]
    require(len(observed_ids) == len(set(observed_ids)), f"Duplicate detail key: {image}")
    native = {scanner: set(findings[scanner]) for scanner in SCANNERS}
    trivy, grype = (native[scanner] for scanner in SCANNERS)
    shared = trivy & grype
    exclusive = {"trivy": trivy - grype, "grype": grype - trivy}
    union = trivy | grype
    require(set(observed_ids) == union and all(CVE.fullmatch(identifier) for identifier in observed_ids),
            f"Detail CVE coverage: {image}")
    require((len(trivy), len(grype), len(shared), len(exclusive["trivy"]),
             len(exclusive["grype"]), len(union)) == tuple(total[field] for field in TOTAL_FIELDS),
            f"Set identities: {image}")
    require(len(trivy) + len(grype) - len(shared) == len(union), f"Union accounting: {image}")

    memberships = {scanner: defaultdict(set) for scanner in SCANNERS}
    conflicts = Counter()
    for row in details:
        identifier = row["cve_id"]
        classification = "shared" if identifier in shared else next(
            f"{scanner}_exclusive" for scanner in SCANNERS if identifier in exclusive[scanner]
        )
        require(row["classification"] == classification, f"Detail membership: {image}/{identifier}")
        for scanner in SCANNERS:
            originals = json.loads(row[f"{scanner}_original_severity_counts"])
            raw_counts = {item["severity"]: item["count"] for item in originals}
            selected = row[f"{scanner}_severity"]
            present = identifier in native[scanner]
            conflict = len({category(value) for value in raw_counts}) > 1
            require(len(originals) == len(raw_counts)
                    and raw_counts == findings[scanner].get(identifier, {})
                    and sum(raw_counts.values()) == row[f"{scanner}_native_match_count"]
                    and missing_fields[scanner][identifier] == row[f"{scanner}_missing_severity_field_count"]
                    and row[f"{scanner}_present"] == present
                    and row[f"{scanner}_severity_conflict"] == conflict
                    and selected == (resolve_severity(raw_counts)[0] if present else ""),
                    f"Detail severity evidence: {image}/{identifier}/{scanner}")
            if present:
                memberships[scanner][selected].add(identifier)
                conflicts[scanner] += conflict
    for scanner in SCANNERS:
        require(conflicts[scanner] == total[f"{scanner}_severity_conflict_count"]
                and sum(map(len, memberships[scanner].values())) == len(native[scanner])
                and set(memberships[scanner]) <= set(severities), f"Severity coverage: {image}/{scanner}")

    require([row["severity"] for row in severity_rows] == list(severities)
            and [(row["trivy_severity"], row["grype_severity"]) for row in agreement_rows]
            == list(product(severities, repeat=2)), f"Severity and agreement keys: {image}")
    require(sum(row["shared_cve_count"] for row in agreement_rows) == len(shared),
            f"Agreement matrix total: {image}")
    for row in agreement_rows:
        expected = memberships["trivy"][row["trivy_severity"]] & memberships["grype"][row["grype_severity"]]
        require(row["shared_cve_count"] == len(expected), f"Agreement matrix cell: {image}")
    for row in severity_rows:
        severity = row["severity"]
        trivy_at = memberships["trivy"][severity]
        grype_at = memberships["grype"][severity]
        require(tuple(row[field] for field in SEVERITY_FIELDS) == (
            len(trivy_at), len(grype_at), len(trivy_at & shared), len(grype_at & shared),
            len(trivy_at & grype_at), len(trivy_at & exclusive["trivy"]), len(grype_at & exclusive["grype"]),
        ), f"Severity identities: {image}/{severity}")
        require(row["shared_trivy_severity_count"] == sum(
            cell["shared_cve_count"] for cell in agreement_rows if cell["trivy_severity"] == severity
        ) and row["shared_grype_severity_count"] == sum(
            cell["shared_cve_count"] for cell in agreement_rows if cell["grype_severity"] == severity
        ), f"Agreement matrix margins: {image}/{severity}")


def write_csv(path, fields, rows):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        require(reader.fieldnames == list(fields), f"CSV header round-trip: {path.name}")
        for stored, row in zip(reader, rows, strict=True):
            require(stored == {key: str(row[key]) for key in fields}, f"CSV row round-trip: {path.name}")


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def markdown_table(headers, rows):
    yield "| " + " | ".join(headers) + " |"
    yield "| " + " | ".join("---" for _ in headers) + " |"
    for row in rows:
        yield "| " + " | ".join(str(value).replace("|", r"\|") for value in row) + " |"


def plot_svg(path, title, subtitle, panels, series):
    """Draw grouped bars with zero-based, independently scaled linear panels."""
    column_count = min(2, len(panels))
    panel_width, panel_height = 510, 252
    width = column_count * panel_width
    height = 102 + ((len(panels) + column_count - 1) // column_count) * panel_height
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="title description" '
        f'viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        f'<title id="title">{escape(title)}</title><desc id="description">{escape(subtitle)}</desc>',
        '<rect width="100%" height="100%" fill="white"/>',
        '<g font-family="sans-serif" fill="#16263b">',
        f'<text x="24" y="31" font-size="22" font-weight="bold">{escape(title)}</text>',
        f'<text x="24" y="57" font-size="12">{escape(subtitle)}</text>',
    ]
    for index, (name, color) in enumerate(series):
        x = 24 + index * 128
        parts.append(f'<rect x="{x}" y="72" width="14" height="14" fill="{color}"/>')
        parts.append(f'<text x="{x + 20}" y="84" font-size="12">{escape(name)}</text>')
    for index, (heading, labels, values) in enumerate(panels):
        left = 60 + index % column_count * panel_width
        top = 136 + index // column_count * panel_height
        plot_width, plot_height = 426, 156
        bottom = top + plot_height
        maximum = max(max(group) for group in values)
        tick_step = 1
        for magnitude in range(len(str(maximum)) + 1):
            steps = [factor * 10**magnitude for factor in (1, 2, 5)]
            eligible = [step for step in steps if 4 * step >= maximum]
            if eligible:
                tick_step = min(eligible)
                break
        tick_count = max(1, (maximum + tick_step - 1) // tick_step)
        ceiling = tick_step * tick_count
        parts.append(f'<text x="{left}" y="{top - 19}" font-size="16" font-weight="bold">{escape(heading)}</text>')
        for tick in range(tick_count + 1):
            y = bottom - tick * plot_height / tick_count
            parts.append(f'<line x1="{left}" y1="{y:.2f}" x2="{left + plot_width}" y2="{y:.2f}" stroke="#bdc9d6"/>')
            parts.append(f'<text x="{left - 8}" y="{y + 4:.2f}" text-anchor="end" font-size="11">{tick * tick_step:,}</text>')
        group_width = plot_width / len(labels)
        bar_width = 38 / len(series)
        for group, (label, counts) in enumerate(zip(labels, values, strict=True)):
            center = left + (group + 0.5) * group_width
            parts.append(f'<text x="{center:.2f}" y="{bottom + 17}" text-anchor="middle" font-size="11">{escape(label)}</text>')
            for bar, ((name, color), count) in enumerate(zip(series, counts, strict=True)):
                x = center + (bar - len(series) / 2) * bar_width
                height_px = count / ceiling * plot_height
                if count:
                    parts.append(f'<rect x="{x:.2f}" y="{bottom - height_px:.2f}" width="{bar_width - 2:.2f}" '
                                 f'height="{height_px:.4f}" fill="{color}"><title>{escape(heading)}, '
                                 f'{escape(label)}, {escape(name)}: {count:,}</title></rect>')
        center = left + plot_width / 2
        parts.append(f'<text x="{center:.2f}" y="{bottom + 36}" text-anchor="middle" font-size="11">Python label</text>')
    parts.append("</g></svg>")
    path.write_text("\n".join(parts) + "\n", encoding="utf-8")


def write_charts(output, totals, severity_rows, severities):
    chart_dir = output / "charts"
    chart_dir.mkdir()
    counts = {(row["os_variant"], row["python_label"], row["severity"]): row for row in severity_rows}
    scanners = (("Trivy", "#1764a0"), ("Grype", "#af5100"))
    for variant in VARIANTS:
        panels = [
            (severity, LABELS, [[counts[variant, label, severity][field] for field in TOTAL_FIELDS[:2]]
                                for label in LABELS])
            for severity in severities
        ]
        plot_svg(chart_dir / f"severity-{variant}.svg", f"Trivy and Grype severity — {variant}",
                 "Distinct CVEs per image. Each severity panel has its own vertical scale.",
                 panels, scanners)
    partitions = (("Shared", "#287a5b"), ("Trivy only", scanners[0][1]), ("Grype only", scanners[1][1]))
    for filename, variants in (
        ("shared-and-exclusive-all-images.svg", VARIANTS),
        ("shared-and-exclusive-alpine.svg", VARIANTS[:2]),
        ("shared-and-exclusive-debian.svg", VARIANTS[2:]),
    ):
        panels = [
            (variant, LABELS, [[row[field] for field in TOTAL_FIELDS[2:5]]
                                for row in totals if row["os_variant"] == variant])
            for variant in variants
        ]
        plot_svg(chart_dir / filename, "Shared and scanner-exclusive CVEs",
                 "Distinct CVEs per image. Each OS panel has its own vertical scale.",
                 panels, partitions)


def write_report(output, tables, summary):
    totals, severity_rows, agreement_rows, details, variants = tables
    aggregate = summary["totals_summed_across_images"]
    same = summary["shared_same_severity"]
    shared = aggregate["shared_cve_count"]
    union = aggregate["union_cve_count"]
    more = summary["images_with_more_cves"]
    excluded = summary["non_cve_finding_rows_excluded"]
    principal_headers = ("Trivy", "Grype", "Shared", "Trivy only", "Grype only", "Union")
    summary_fields = ("image_count", *(f"{field}_sum" for field in TOTAL_FIELDS),
                      "shared_union_percent", "shared_same_severity_percent")
    lines = [
        "# Trivy and Grype comparison — December 2026 Python container images", "",
        "## Principal results", "",
        f"The verified catalog selected **{len(totals)} linux/amd64 images**. "
        f"The totals below count image–CVE pairs: a CVE present in multiple images counts once in each image.", "",
        *markdown_table(principal_headers, [tuple(f"{aggregate[field]:,}" for field in TOTAL_FIELDS)]), "",
        f"- Shared CVEs represented **{percent(shared, union)}%** of the union. "
        f"The two scanners agreed on severity for **{same:,} of {shared:,} shared pairs "
        f"({percent(same, shared)}%)**; **{shared - same:,}** differed.",
        f"- Trivy reported more distinct CVEs on **{more['trivy']}** images; Grype on **{more['grype']}**; "
        f"**{more['tie']}** tied.",
        f"- Within-scanner severity conflicts affected **{aggregate[CONFLICT_FIELDS[0]]:,}** Trivy pairs "
        f"and **{aggregate[CONFLICT_FIELDS[1]]:,}** Grype pairs. The raw-label counts and conflict flags "
        "are in `cve_details.csv`.",
        f"- Excluded non-CVE primary findings: **{excluded['trivy']:,}** Trivy rows and "
        f"**{excluded['grype']:,}** Grype rows, before deduplication.", "",
        "### Severity across all images", "",
        *markdown_table(("Severity", "Trivy", "Grype", "Shared: Trivy", "Shared: Grype",
                         "Shared: same", "Trivy only", "Grype only"), (
            (severity, *(f"{count:,}" for count in counts))
            for severity, counts in summary["severity_summed_across_images"].items()
        )), "",
        "### Most frequent severity disagreements", "",
        *markdown_table(("Trivy severity", "Grype severity", "Shared image–CVE pairs"),
                        ((t, g, f"{count:,}") for t, g, count in summary["top_severity_disagreements"])), "",
        "## Comparison by OS variant", "",
        "Counts are sums over the six images in each variant. Percentages use pooled counts "
        "(shared ÷ union and severity agreement ÷ shared). The variant CSV includes mean, minimum and maximum per image.", "",
        *markdown_table(("OS variant", "Images", *principal_headers, "Shared / union %", "Agreement %"), (
            (row["os_variant"], *(row[field] for field in summary_fields)) for row in variants
        )), "",
        "## Totals for all 36 images", "",
        *markdown_table(("Image", "Built Python", *principal_headers, "Trivy conflicts", "Grype conflicts"), (
            (row["image"], row["python_version_built"], *(row[field] for field in (*TOTAL_FIELDS, *CONFLICT_FIELDS)))
            for row in totals
        )), "",
        "## Severity comparison for all 36 images", "",
        "`Shared: Trivy` and `Shared: Grype` are the respective scanner marginals among shared CVEs. "
        "`Shared: same` is their cross-tabulation diagonal. A CVE with different severities contributes to "
        "the respective marginals but not the diagonal or either exclusive column.", "",
    ]
    for variant in VARIANTS:
        lines.extend((
            f"### {variant}", "",
            f"[Grouped severity chart](charts/severity-{variant}.svg)", "",
            *markdown_table(("Python label", "Severity", "Trivy", "Grype", "Shared: Trivy", "Shared: Grype",
                             "Shared: same", "Trivy only", "Grype only"), (
                (row["python_label"], row["severity"], *(row[field] for field in SEVERITY_FIELDS))
                for row in severity_rows if row["os_variant"] == variant
            )), "",
        ))
    lines.extend((
        "## Shared and exclusive count charts", "",
        "[All 36 images](charts/shared-and-exclusive-all-images.svg) · "
        "[Alpine images](charts/shared-and-exclusive-alpine.svg) · "
        "[Debian images](charts/shared-and-exclusive-debian.svg)", "",
        "## Counting rules and interpretation", "",
        "- Primary IDs only: Trivy `Results[].Vulnerabilities[].VulnerabilityID` and Grype "
        "`matches[].vulnerability.id`. Only exact `CVE-YYYY-NNNN…` identifiers are retained. "
        "Related IDs, aliases and non-CVE advisories are excluded.",
        "- Membership is determined by exact CVE ID within each image. Severity comes from Trivy `Severity` "
        "and Grype `vulnerability.severity`, with no CVSS recalculation. These exploratory results "
        "do not establish either scanner as ground truth.",
        "- Standard severity spelling is normalized for display and comparison, leaving native values and "
        "occurrence counts intact as JSON in the detail CSV. The highest reported severity is selected in this order: "
        "Critical > High > Medium > Low > Negligible. Additional native labels are preserved; an unranked value "
        "is selected only when there is no ranked severity and it is the only unranked label. `Unknown` and "
        "`Missing` are separate fallbacks (`null`, absent or blank is missing); a scanner with no finding "
        "has a blank selected severity and presence 0. The missing-field counter distinguishes absent keys from "
        "explicit `null`. A conflict means more than one distinct severity category in one scanner and image for a CVE.",
        "- The `3.14-rc` historical image label denotes the built version `3.14.0b4` in all six images.",
        "- The complete cross-tabulation includes zero-count cells. Rows and columns correspond to Trivy and Grype, "
        "respectively. The comparison is specific to the archived reports and database snapshots.",
        "- Input selection uses only the verified catalog’s authoritative configurations. The catalog and per-image "
        "provenance, scanner command evidence and versions, database identities and freshness policy, and validation "
        "outcomes are recorded in `validation.json`. Image archives and database binaries are referenced by catalog "
        "identity; their checksums were verified in the collection audit, rather than recomputed here.", "",
        "## Validation and reproduction", "",
        f"**PASS** — {len(totals)} unique images; {2 * len(totals)} scanner report sizes and SHA-256 values "
        f"verified; {len(details):,} unique image–CVE rows; {len(severity_rows):,} image–severity rows; "
        f"{len(agreement_rows):,} cross-tabulation cells; {len(variants)} variant rows. "
        "Set partitions, severity and agreement margins, raw classifications, variant sums and CSV round-trips passed.", "",
        "Use Python 3.11 or later with the standard library. Set `SCRIPT` to the comparison script, `CATALOG` to "
        "the canonical catalog, `REPO` to the Git checkout, and `OUTPUT` to a new directory outside both inputs.", "",
        "```sh", 'python3 -B "$SCRIPT" --catalog "$CATALOG" --repository "$REPO" --output "$OUTPUT"', "```", "",
        "Verify the completed outputs from their directory with `sha256sum -c SHA256SUMS`.", "",
    ))
    (output / "report.md").write_text("\n".join(lines), encoding="utf-8")


def compute(root, catalog, validation):
    entries = catalog_entries(catalog)
    runs = recorded_runs(root, catalog, entries)
    validation["selected_runs"] = runs
    validation["images"] = []
    inputs = []
    native_labels = set()
    excluded = Counter()
    for entry in entries:
        metadata = image_fields(entry)
        final = verified_json(root, entry["final_validation"])
        require(final["archive"] == entry["image_identity"]
                and final["configuration"]["python_version"] == entry["python_label"]
                and final["configuration"]["os_variant"] == entry["os_variant"], f"Final validation: {metadata['image']}")
        findings, missing_fields, reports = {}, {}, {}
        for scanner in SCANNERS:
            findings[scanner], missing_fields[scanner], reports[scanner] = snapshots_and_findings(
                root, entry, runs[entry["run_id"]], final, scanner,
            )
            native_labels.update(reports[scanner]["native_severity_labels"])
            excluded[scanner] += reports[scanner]["non_cve_findings_excluded"]
        validation["images"].append(dict(
            metadata, run_id=entry["run_id"], platform=entry["platform"], image_identity=entry["image_identity"],
            archive=entry["artifacts"]["archive"], dockerfile_provenance=entry["dockerfile_provenance"],
            collection_final_validation=entry["final_validation"], scanner_reports=reports,
        ))
        inputs.append((metadata, findings, missing_fields))

    extra = sorted({category(label) for label in native_labels}.difference(BASE_SEVERITIES))
    severities = (*BASE_SEVERITIES[:-2], *extra, *BASE_SEVERITIES[-2:])
    totals, severity_rows, agreement_rows, details = [], [], [], []
    for metadata, findings, missing_fields in inputs:
        image_details = list(compare_image(metadata, findings, missing_fields))
        total, image_severity, image_agreement = summarize_image(metadata, image_details, severities)
        validate_image(metadata, findings, missing_fields, image_details, total, image_severity, image_agreement, severities)
        totals.append(total)
        severity_rows.extend(image_severity)
        agreement_rows.extend(image_agreement)
        details.extend(image_details)

    variants = [
        summarize_variant(variant, [row for row in totals if row["os_variant"] == variant],
                          [row for row in severity_rows if row["os_variant"] == variant])
        for variant in VARIANTS
    ]
    aggregate = {field: sum(row[field] for row in totals) for field in (*TOTAL_FIELDS, *CONFLICT_FIELDS)}
    same = sum(row["shared_same_severity_count"] for row in severity_rows)
    require(all(row["image_count"] == len(LABELS) for row in variants)
            and all(sum(row[f"{field}_sum"] for row in variants) == value for field, value in aggregate.items())
            and sum(row["shared_same_severity_count_sum"] for row in variants) == same,
            "Variant coverage or reconciliation failure")
    for variant in variants:
        members = [row for row in details if row["os_variant"] == variant["os_variant"]]
        counts = Counter(row["classification"] for row in members)
        require((counts["shared"], counts["trivy_exclusive"], counts["grype_exclusive"], len(members)) ==
                tuple(variant[f"{field}_sum"] for field in TOTAL_FIELDS[2:]), "Variant detail reconciliation")
    require(len(details) == aggregate["union_cve_count"], "Union does not match detail row count")

    disagreements = Counter()
    for row in agreement_rows:
        pair = (row["trivy_severity"], row["grype_severity"])
        if pair[0] != pair[1] and row["shared_cve_count"]:
            disagreements[pair] += row["shared_cve_count"]
    require(disagreements.total() + same == aggregate["shared_cve_count"], "Agreement diagonal reconciliation")
    summary = {
        "totals_summed_across_images": aggregate,
        "severity_summed_across_images": {
            severity: [sum(row[field] for row in severity_rows if row["severity"] == severity)
                       for field in SEVERITY_FIELDS]
            for severity in severities
        },
        "shared_same_severity": same,
        "shared_different_severity": disagreements.total(),
        "top_severity_disagreements": [(t, g, count) for (t, g), count in disagreements.most_common(5)],
        "non_cve_finding_rows_excluded": dict(excluded),
        "images_with_more_cves": {
            "trivy": sum(row["trivy_cve_count"] > row["grype_cve_count"] for row in totals),
            "grype": sum(row["grype_cve_count"] > row["trivy_cve_count"] for row in totals),
            "tie": sum(row["trivy_cve_count"] == row["grype_cve_count"] for row in totals),
        },
    }
    return (totals, severity_rows, agreement_rows, details, variants), severities, summary


def run(args):
    catalog_path = args.catalog.expanduser().resolve(strict=True)
    repository = args.repository.expanduser().resolve(strict=True)
    output = args.output.expanduser().resolve()
    root = catalog_path.parent
    git_root = Path(subprocess.check_output(
        ["git", "-C", str(repository), "rev-parse", "--show-toplevel"], text=True,
    ).strip()).resolve()
    require(not output.is_relative_to(root) and not output.is_relative_to(git_root),
            "Output must be outside the dataset and repository")
    output.mkdir()
    validation = {"status": "failed", "started_utc": utc_now()}
    try:
        git = ["git", "--no-optional-locks", "-C", str(git_root)]
        source = Path(__file__).resolve().read_bytes()
        script = output / "compare_scanners.py"
        script.write_bytes(source)
        catalog_data = catalog_path.read_bytes()
        catalog = json.loads(catalog_data)
        verified_bytes(root, catalog["audit_report"])
        validation.update({
            "dataset_id": catalog["dataset_id"],
            "catalog": {"path": str(catalog_path), "sha256": sha256(catalog_data).hexdigest(),
                        "size_bytes": len(catalog_data), "created_utc": catalog["catalog_created_utc"]},
            "collection_audit": catalog["audit_report"],
            "script_sha256": sha256(source).hexdigest(),
            "effective_command": [sys.executable, *sys.argv],
            "working_directory": str(Path.cwd()),
            "repository_revision": subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip(),
            "repository_working_tree_status": subprocess.check_output([*git, "status", "--short"], text=True),
            "python_version": sys.version,
            "analysis_platform": platform.platform(),
            "image_platform": catalog["platform"],
        })
        tables, severities, summary = compute(root, catalog, validation)
        totals, severity_rows, agreement_rows, details, variants = tables
        table_specs = (
            ("per_image_totals.csv", (*IMAGE_FIELDS, *TOTAL_FIELDS, *CONFLICT_FIELDS), totals),
            ("per_image_severity.csv", (*IMAGE_FIELDS, "severity", *SEVERITY_FIELDS), severity_rows),
            ("severity_agreement.csv", (*IMAGE_FIELDS, "trivy_severity", "grype_severity", "shared_cve_count"),
             agreement_rows),
            ("cve_details.csv", (*IMAGE_FIELDS, "cve_id", "classification", *(
                f"{scanner}_{field}" for scanner, field in product(SCANNERS, DETAIL_FIELDS)
            )), details),
            ("comparison_by_variant.csv", tuple(variants[0]), variants),
        )
        for filename, fields, rows in table_specs:
            write_csv(output / filename, fields, rows)
        write_charts(output, totals, severity_rows, severities)
        write_report(output, tables, summary)
        validation.update({
            "status": "passed", "exit_code": 0, "completed_utc": utc_now(), "summary": summary,
            "checks": [
                "Unique 6 × 6 catalog coverage, image identities and report paths; authoritative run coverage",
                "Catalog-linked audit, report and evidence sizes and SHA-256 checks",
                "Completed scanner stages, zero scanner exit codes, matching report identities and database freshness at launch",
                "Unique image–CVE keys, primary CVE syntax, exact scanner membership and native severity evidence",
                "Per-image total and severity partitions, cross-tabulation cells, diagonal and marginals",
                "Variant coverage and reconciliation, global union and agreement reconciliation",
                "CSV header, row and value round-trips",
            ],
            "severity_categories": severities,
            "verified_scanner_reports": len(totals) * len(SCANNERS),
            "table_row_counts": {name: len(rows) for name, _, rows in table_specs},
        })
        write_json(output / "validation.json", validation)
        with (output / "SHA256SUMS").open("x", encoding="utf-8") as manifest:
            for path in sorted(output.rglob("*")):
                if path.is_file() and path != output / "SHA256SUMS":
                    digest = sha256(path.read_bytes()).hexdigest()
                    manifest.write(f"{digest}  {path.relative_to(output).as_posix()}\n")
    except Exception as error:
        validation.update({"status": "failed", "exit_code": 1, "completed_utc": utc_now(), "error": str(error)})
        write_json(output / "failure.json", validation)
        raise
    print(f"PASS: {len(totals)} images, {len(details):,} image–CVE rows. Output: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True, help="Verified collection-catalog.json")
    parser.add_argument("--repository", type=Path, required=True, help="Repository for source-state provenance")
    parser.add_argument("--output", type=Path, required=True, help="A new directory outside the inputs")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
