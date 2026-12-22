from collections import Counter
from copy import deepcopy
import ctypes
from datetime import date
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from icfec2027.analysis import evidence_analysis as evidence


CVE = "CVE-2025-12345"
TEMP = "TEMP-0841856-B18BAF"
BOOKWORM = "3.12-bookworm"


def finding(identifier, package):
    return {"VulnerabilityID": identifier, "PkgName": package, "InstalledVersion": "1",
            "DataSource": {"ID": "debian"}}


def report(image, findings, created_at="2025-07-12T23:30:00-03:00"):
    python, variant, _ = next(
        name.split("/") for name in evidence.REPORT_PATHS if image == "-".join(name.split("/")[:2])
    )
    os, version = evidence.VARIANT_OS[variant]
    label = f"trivy-scan:{image}"
    image_id = "sha256:" + sha256(image.encode()).hexdigest()
    return {
        "ArtifactName": label, "ArtifactType": "container_image", "CreatedAt": created_at, "SchemaVersion": 2,
        "Metadata": {
            "OS": {"Family": os, "Name": version}, "ImageID": image_id,
            "RepoTags": [label], "RepoDigests": [f"trivy-scan@{image_id}"],
            "ImageConfig": {"os": "linux", "architecture": "amd64", "created": "2025-07-11T00:00:00Z",
                            "config": {"Env": [f"PYTHON_VERSION={evidence.PYTHON_VERSIONS[python]}"]}},
        },
        "Results": [{"Type": os, "Class": "os-pkgs", "Target": f"{image} target",
                     "Vulnerabilities": findings}],
    }


def classification(identifier, predicate, state, coverage="complete"):
    return {
        "identifier": identifier, "predicate": predicate, "classification": state, "coverage": coverage,
        "sources": [{"name": "Test adjudication", "snapshot_or_revision": "fixture-1"}],
        "reason": "Synthetic classification",
    }


def indexed_classifications(rows, identifiers):
    return evidence.classification_index({"schema_version": 1, "records": rows}, identifiers)


def tracker_entry(status, **fields):
    return {"releases": {"bookworm": {"status": status, **fields}}}


def make_records(findings, tracker=None, classifications=None):
    membership = {
        identifier: {BOOKWORM: rows}
        for identifier, rows in evidence.report_inventory(report(BOOKWORM, findings)).items()
    }
    return evidence.build_records(
        membership, {BOOKWORM: {"release": "bookworm"}},
        {evidence.T0: {CVE: 0.0}, evidence.T1: {}}, {CVE: date(2025, 7, 12)},
        tracker or {}, classifications or {},
    )


def load(path):
    return json.loads(path.read_bytes())


def catalog(entries=()):
    return {"catalogVersion": evidence.KEV_VERSION, "dateReleased": "2026-12-11T20:18:40.5654Z",
            "count": len(entries), "vulnerabilities": list(entries)}


def classification_document():
    predicates, records = {}, []
    for predicate, day, state in zip(evidence.CLASSIFICATIONS, ("2026-11-18", "2026-12-04", "2026-12-10"),
                                     ("yes", "no", "not_applicable")):
        source = {"name": f"Fixture source for {predicate}", "snapshot_or_revision": "fixture-1",
                  "snapshot_date": day, "provenance": f"Archive fixture: {predicate}",
                  "sha256": sha256(predicate.encode()).hexdigest()}
        predicates[predicate] = {
            "evidence_as_of": evidence.T1, "required_sources": [source],
            "adjudication_rule": "Use the adjudicated fixture outcome.",
            "applicability_rule": "Read the fixture applicability field.",
            "conflict_rule": "Leave divergent fixture outcomes unresolved.",
        }
        records.append({**classification(CVE, predicate, state), "sources": [dict(source)]})
    return {"schema_version": 2, "methodology": {"name": "Fixture method", "revision": "fixture-1",
                                                  "predicates": predicates}, "records": records}


def shared_source_document(**l3_overrides):
    document = classification_document()
    predicates = document["methodology"]["predicates"]
    source = {**predicates["l2"]["required_sources"][0], **l3_overrides}
    predicates["l3"]["required_sources"] = [source]
    next(row for row in document["records"] if row["predicate"] == "l3")["sources"] = [dict(source)]
    return document


class InventoryTests(unittest.TestCase):
    def test_identifier_namespaces(self):
        for identifier in (CVE, "CVE-2025-0001"):
            self.assertEqual(evidence.identifier_type(identifier), "cve")
        self.assertEqual(evidence.identifier_type(TEMP), "debian_temp")
        for identifier in ("GHSA-test", "cve-2025-12345", "CVE-2025-123", TEMP + "x"):
            self.assertEqual(evidence.identifier_type(identifier), "unexpected")
        unexpected = "GHSA-abcd"
        records = make_records([finding(TEMP, "apt"), finding(unexpected, "apt")])
        self.assertEqual(list(records), [unexpected, TEMP])
        self.assertEqual(records[TEMP]["identifier"], TEMP)
        self.assertEqual(records[unexpected]["identifier"], unexpected)

    def test_duplicate_findings_and_cross_image_deduplication(self):
        full = report(BOOKWORM, [finding(CVE, "apt"), finding(CVE, "libapt")])
        full["Results"].append({"Type": "debian", "Target": "second", "Vulnerabilities": [finding(CVE, "apt")]})
        slim = report("3.12-slim-bookworm", [finding(CVE, "apt"), finding(TEMP, "apt")])
        alpine = report("3.12-alpine3.21", [])
        alpine["Results"][0].pop("Vulnerabilities")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for variant, data in (("bookworm", full), ("slim-bookworm", slim), ("alpine3.21", alpine)):
                path = root / "3.12" / variant / "trivy-image.json"
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps(data))
            profiles = {
                BOOKWORM: [{"cve": CVE}] * 3,
                "3.12-slim-bookworm": [{"cve": CVE}, {"cve": TEMP}],
                "3.12-alpine3.21": [],
            }
            images, membership = evidence.read_study(root, profiles, load)
            self.assertEqual(sorted(membership), [CVE, TEMP])
            self.assertEqual(list(membership[CVE]), [BOOKWORM, "3.12-slim-bookworm"])
            self.assertEqual(images["3.12-alpine3.21"]["identifiers"], [])
            self.assertEqual(images[BOOKWORM]["identifiers"], [CVE])
            rows = membership[CVE][BOOKWORM]
            self.assertEqual([row["package_finding"]["PkgName"] for row in rows], ["apt", "libapt", "apt"])
            self.assertEqual([row["section_index"] for row in rows], [0, 0, 1])
            self.assertEqual(rows[2]["section"]["Target"], "second")
            self.assertEqual(rows[0]["package_finding"]["DataSource"], {"ID": "debian"})
            profiles[BOOKWORM].pop()
            with self.assertRaisesRegex(ValueError, "multiplicities"):
                evidence.read_study(root, profiles, load)
            profiles[BOOKWORM].append({"cve": CVE})
            full["CreatedAt"] = "2026-12-18T12:00:00Z"
            (root / "3.12/bookworm/trivy-image.json").write_text(json.dumps(full))
            with self.assertRaisesRegex(ValueError, "July 12, 2025"):
                evidence.read_study(root, profiles, load)

    def test_canonical_layout_rejects_matched_empty_subset_and_unexpected_reports(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            profiles = {}
            for image in evidence.SHORTLIST_IMAGES:
                variant = image.removeprefix("3.12-")
                path = root / "3.12" / variant / "trivy-image.json"
                path.parent.mkdir(parents=True)
                evidence.write_json(path, report(image, []))
                profiles[image] = []
            with self.assertRaisesRegex(ValueError, "Canonical July report population mismatch"):
                evidence.read_study(root, profiles, load, canonical=True)
            extra = root / "extra/3.12/bookworm/trivy-image.json"
            extra.parent.mkdir(parents=True)
            evidence.write_json(extra, report(BOOKWORM, []))
            with self.assertRaisesRegex(ValueError, "extra=.*extra/3.12/bookworm"):
                evidence.read_study(root, profiles, load, canonical=True)

    def test_image_label_os_platform_and_timestamp_must_match(self):
        original = report(BOOKWORM, [])
        for field, value, error in (
            ("ArtifactName", "trivy-scan:3.11-bookworm", "expected the July"),
            ("CreatedAt", "2025-07-12 invalid", "timezone-aware"),
            ("CreatedAt", "2025-07-12T24:00:00-03:00", "timezone-aware"),
        ):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, error):
                evidence.validate_report({**original, field: value}, Path("fixture"), "3.12", "bookworm")
        for field, value in (("Family", "alpine"), ("Name", "11.11")):
            wrong_os = deepcopy(original)
            wrong_os["Metadata"]["OS"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "conflicts with OS metadata"):
                evidence.validate_report(wrong_os, Path("fixture"), "3.12", "bookworm")
        wrong_section = deepcopy(original)
        wrong_section["Results"][0]["Type"] = "alpine"
        with self.assertRaisesRegex(ValueError, "report sections"):
            evidence.validate_report(wrong_section, Path("fixture"), "3.12", "bookworm")
        wrong_platform = deepcopy(original)
        wrong_platform["Metadata"]["ImageConfig"]["architecture"] = "arm64"
        with self.assertRaisesRegex(ValueError, "linux/amd64"):
            evidence.validate_report(wrong_platform, Path("fixture"), "3.12", "bookworm")
        wrong_python = deepcopy(original)
        wrong_python["Metadata"]["ImageConfig"]["config"]["Env"] = ["PYTHON_VERSION=3.11.13"]
        with self.assertRaisesRegex(ValueError, "Python version"):
            evidence.validate_report(wrong_python, Path("fixture"), "3.12", "bookworm")

    def test_duplicate_local_image_identity_is_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            full, slim = (report(image, []) for image in evidence.SHORTLIST_IMAGES)
            slim["Metadata"]["ImageID"] = full["Metadata"]["ImageID"]
            slim["Metadata"]["RepoDigests"] = full["Metadata"]["RepoDigests"]
            for variant, image in (("bookworm", full), ("slim-bookworm", slim)):
                path = root / "3.12" / variant / "trivy-image.json"
                path.parent.mkdir(parents=True)
                evidence.write_json(path, image)
            with self.assertRaisesRegex(ValueError, "duplicate July image identity"):
                evidence.read_study(root, {image: [] for image in evidence.SHORTLIST_IMAGES}, load)


class EvidenceTests(unittest.TestCase):
    def test_empty_populations_have_available_zeros(self):
        table = evidence.evidence_table([])
        for predicate in (*evidence.CLASSIFICATIONS, "l2_or_l3", "l4_kev_catalog"):
            self.assertEqual(table[predicate]["count"], 0)
            self.assertEqual(table[predicate]["status"], "available")
        self.assertEqual([stage["count"] for stage in evidence.shortlist([], {}, "bookworm")], [0] * 5)

    def test_missing_evidence_and_explicit_negative_or_not_applicable(self):
        classifications = indexed_classifications([
            classification(CVE, "l2", "no"),
            classification(TEMP, "l2", "not_applicable"),
            classification(CVE, "l3", "unknown", "partial"),
        ], {CVE, TEMP})
        records = make_records([finding(CVE, "apt"), finding(TEMP, "apt")], classifications=classifications)
        self.assertEqual(records[CVE]["epss"][evidence.T0], 0.0)
        self.assertIsNone(records[TEMP]["epss"][evidence.T0])
        self.assertEqual(records[TEMP]["classifications"]["l3"]["coverage"], "missing")
        table = evidence.evidence_table(list(records.values()))
        self.assertEqual(table["l2"]["count"], 0)
        self.assertEqual(table["l2"]["membership_counts"]["no"], 1)
        self.assertEqual(table["l2"]["membership_counts"]["not_applicable"], 1)
        self.assertIsNone(table["l3"]["count"])
        self.assertEqual(table["l3"]["membership_counts"]["no"], 0)
        self.assertIsNone(table["ssvc_automatable"]["count"])

    def test_overlapping_independent_predicates(self):
        other = "CVE-2025-12346"
        classifications = indexed_classifications([
            classification(CVE, "l2", "no"), classification(CVE, "l3", "no"),
            classification(other, "l2", "yes"), classification(other, "l3", "yes"),
        ], {CVE, other})
        records = make_records([finding(CVE, "apt"), finding(other, "apt")], classifications=classifications)
        table = evidence.evidence_table(list(records.values()))
        self.assertEqual(evidence.evidence_union(records[CVE]), "no")
        self.assertEqual(records[CVE]["kev"]["catalog_membership"], "yes")
        self.assertEqual([table[key]["count"] for key in ("l2", "l3", "l2_or_l3", "l4_kev_catalog")], [1] * 4)

    def test_kev_date_added_is_inclusive_and_separate_from_membership(self):
        before, on_date, after, absent = [f"CVE-2025-{number}" for number in range(1000, 1004)]
        indexed = evidence.kev_index(catalog([
            {"cveID": before, "dateAdded": "2026-07-22"}, {"cveID": on_date, "dateAdded": "2026-07-23"},
            {"cveID": after, "dateAdded": "2026-07-24"},
        ]))
        results = [evidence.kev_evidence(identifier, indexed) for identifier in (before, on_date, after, absent, TEMP)]
        self.assertEqual([row["catalog_membership"] for row in results], ["yes", "yes", "yes", "no", "not_applicable"])
        self.assertEqual([row["date_added_at_or_before"][evidence.T0] for row in results],
                         ["yes", "yes", "no", "no", "not_applicable"])

    def test_classification_validation_and_partial_positive(self):
        for rows in (
            [classification(CVE, "l2", "no", "partial")],
            [classification(CVE, "l2", "no"), classification(CVE, "l2", "yes")],
            [classification(TEMP, "l2", "yes")],
            [{**classification(CVE, "l2", "no"), "sources": []}],
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                indexed_classifications(rows, {CVE})
        indexed = indexed_classifications([classification(CVE, "l2", "yes", "partial")], {CVE})
        records = make_records([finding(CVE, "apt")], classifications=indexed)
        self.assertEqual(evidence.evidence_union(records[CVE]), "yes")
        with self.assertRaisesRegex(ValueError, "complete l2 classifications"):
            evidence.validate_publication(records, {})

    def test_decidable_union_and_shortlist_do_not_hide_incomplete_review(self):
        indexed = indexed_classifications([
            classification(CVE, "l2", "yes", "partial"),
        ], {CVE})
        records = make_records([finding(CVE, "apt")], classifications=indexed,
                               tracker={CVE: {"apt": tracker_entry("open")}})
        table = evidence.evidence_table(list(records.values()))
        for predicate in ("l2", "l2_or_l3"):
            self.assertEqual(table[predicate]["count"], 1)
            self.assertEqual(table[predicate]["membership_counts"]["yes"], 1)
            self.assertEqual(table[predicate]["source_coverage_counts"]["partial"], 1)
            self.assertEqual(table[predicate]["evidence_completeness"], "incomplete")
        self.assertIsNone(table["l3"]["count"])
        self.assertIsNone(table["ssvc_automatable"]["count"])
        stages = evidence.shortlist([CVE], records, "bookworm")
        self.assertEqual([stage["count"] for stage in stages], [1] * 5)
        self.assertTrue(all(stage["evidence_completeness"] == "incomplete" for stage in stages[1:]))


class DebianTests(unittest.TestCase):
    def test_status_precedence_with_mixed_and_missing_source_entries(self):
        resolved = tracker_entry("resolved")
        low = tracker_entry("open", urgency="unimportant", nodsa="minor")
        undetermined = tracker_entry("undetermined")
        entries = {"linux": resolved, "userspace": low}
        self.assertEqual(evidence.tracker_kernel_only(entries), "no")
        self.assertEqual(evidence.release_status(entries, "bookworm")["status"], "unimportant")
        self.assertEqual(evidence.release_status({**entries, "other": undetermined}, "bookworm")["status"], "no_dsa")
        self.assertEqual(evidence.release_status({"linux": resolved, "other": undetermined}, "bookworm")["status"], "other")
        self.assertEqual(evidence.release_status({"linux": resolved}, "bookworm")["status"], "fixed")
        partial = evidence.release_status({"linux": resolved, "other": {"releases": {}}}, "bookworm")
        self.assertEqual((partial["status"], partial["coverage"], partial["missing_sources"]),
                         ("fixed", "partial", ["other"]))
        self.assertEqual(evidence.release_filter(partial, "fixed"), "unknown")
        missing = evidence.release_status(entries, "bullseye")
        self.assertEqual((missing["status"], missing["coverage"]), ("missing_release", "missing"))
        self.assertEqual(evidence.release_filter(missing, "unimportant"), "unknown")
        records = make_records([finding(CVE, "apt"), finding(TEMP, "apt")], tracker={CVE: entries})
        self.assertEqual(records[CVE]["debian_tracker"]["mapping_status"], "mapped")
        self.assertEqual(records[TEMP]["debian_tracker"]["mapping_status"], "unmapped")
        self.assertEqual(records[CVE]["debian_tracker"]["releases"]["bullseye"]["coverage"], "missing")

    def test_kernel_disagreements_distinguish_unmapped_identifiers(self):
        findings = [finding(CVE, "linux-libc-dev"), finding(TEMP, "linux-libc-dev")]
        records = make_records(findings, tracker={CVE: {"linux": {}, "qemu": {}}})
        images = {BOOKWORM: {"release": "bookworm", "identifiers": sorted(records)}}
        differences = list(evidence.kernel_discrepancies(images, records))
        self.assertEqual([row["comparison"] for row in differences], ["disagreement", "not_comparable"])
        self.assertEqual([row["image_kernel_only"] for row in differences], ["yes", "yes"])
        mixed_image = make_records([*findings, finding(CVE, "qemu")], tracker={CVE: {"linux": {}}})
        self.assertEqual(mixed_image[CVE]["images"][BOOKWORM]["image_kernel_only"], "no")
        self.assertEqual(mixed_image[CVE]["debian_tracker"]["kernel_only"], "yes")

    def test_shortlist_stages_reconcile_membership(self):
        absent, kernel, fixed, low, retained = [f"CVE-2025-{number}" for number in range(1000, 1005)]
        identifiers = [retained, low, absent, fixed, kernel]
        classifications = []
        for identifier in identifiers:
            classifications.extend((
                classification(identifier, "l2", "yes" if identifier in (kernel, fixed, low) else "no"),
                classification(identifier, "l3", "yes" if identifier in (kernel, retained) else "no"),
                classification(identifier, "ssvc_automatable", "no"),
            ))
        tracker = {
            kernel: {"linux": {}},
            fixed: {"apt": tracker_entry("resolved")},
            low: {"apt": tracker_entry("open", urgency="unimportant")},
            retained: {"apt": tracker_entry("open", nodsa="minor")},
        }
        records = make_records([finding(identifier, "apt") for identifier in identifiers],
                               tracker=tracker, classifications=indexed_classifications(classifications, identifiers))
        stages = evidence.shortlist(identifiers, records, "bookworm")
        self.assertEqual([stage["count"] for stage in stages], [5, 4, 3, 2, 1])
        self.assertEqual([stage["removed_identifiers"] for stage in stages[1:]], [[absent], [kernel], [fixed], [low]])
        for before, after in zip(stages, stages[1:]):
            self.assertEqual(sorted(after["identifiers"] + after["removed_identifiers"]), before["identifiers"])
            self.assertTrue(set(after["identifiers"]).isdisjoint(after["removed_identifiers"]))
        self.assertEqual(stages[-1]["identifiers"], [retained])
        evidence.validate_publication(records, {BOOKWORM: stages})
        unavailable = evidence.shortlist(identifiers, records, "bullseye")
        self.assertEqual(unavailable[3]["reason"], "required_evidence_unknown")
        self.assertEqual(unavailable[3]["unresolved_identifiers"], [fixed, low, retained])
        self.assertIsNone(unavailable[4]["count"])
        with self.assertRaisesRegex(ValueError, "not_tracker_fixed"):
            evidence.validate_publication(records, {BOOKWORM: unavailable})


class InputValidationTests(unittest.TestCase):
    def test_strict_json_rejects_duplicate_keys_and_nonfinite_values(self):
        for raw in ('{"records":[{"classification":"no","classification":"yes"}]}',
                    '{"scores": {"CVE-2025-12345": 0, "CVE-2025-12345": 1}}',
                    '{"score":NaN}', '{"score":Infinity}', '{"score":-Infinity}', '{"score":1e400}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                evidence.strict_json(raw)

    def test_kev_rejects_bad_snapshot_dates_and_identifier_namespaces(self):
        for invalid in (
            {**catalog(), "catalogVersion": "2026.12.10"},
            {**catalog(), "dateReleased": "2026-12-12T20:18:40Z"},
            {**catalog(), "dateReleased": "2026-12-11"},
            catalog([{"cveID": CVE, "dateAdded": "2026-12-12"}]),
            catalog([{"cveID": CVE, "dateAdded": "2025-02-29"}]),
            catalog([{"cveID": TEMP, "dateAdded": "2026-12-11"}]),
            catalog([{"cveID": CVE, "dateAdded": "2026-12-11"}] * 2),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                evidence.kev_index(invalid)
        self.assertEqual(evidence.kev_index(catalog([{"cveID": CVE, "dateAdded": "2026-12-11"}])),
                         {CVE: date(2026, 12, 11)})

    def test_epss_requires_frozen_schedule_cve_keys_and_valid_numbers(self):
        original = {day: {} for day in evidence.EPSS_DATES}
        original[evidence.T0][CVE] = 0
        original[evidence.T1][CVE] = 1
        evidence.validate_epss(original)
        for wrong in ({**original, "not-a-date": {}}, {**original, "2026-12-14": {}},
                      {day: scores for day, scores in original.items() if day != "2026-07-30"}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "exact frozen weekly schedule"):
                evidence.validate_epss(wrong)
        for score in (True, "0.0", None, -0.1, 1.01, float("inf"), float("nan")):
            with self.subTest(score=score), self.assertRaisesRegex(ValueError, "Invalid EPSS score"):
                evidence.validate_epss({**original, evidence.T0: {CVE: score}})
        for identifier in (TEMP, "GHSA-test", "CVE-2025-123"):
            with self.subTest(identifier=identifier), self.assertRaisesRegex(ValueError, "Invalid EPSS CVE"):
                evidence.validate_epss({**original, evidence.T0: {identifier: 0}})

    def test_tracker_rejects_invalid_release_values(self):
        for row in ({}, {"status": "typo"}, {"status": False}, {"status": "open", "urgency": "typo"},
                    {"status": "open", "nodsa": False}, {"status": "resolved", "repositories": []},
                    {"status": "open", "nodsa_reason": "ignored"}):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "Invalid Debian Tracker"):
                evidence.tracker_index({"apt": {CVE: {"releases": {"bookworm": row}}}})
        self.assertEqual(evidence.tracker_index({"apt": {CVE: {}, TEMP: {"releases": {}}}})[CVE], {"apt": {}})

    def test_publication_classifications_require_auditable_temporal_methodology(self):
        original = classification_document()
        self.assertEqual(len(evidence.classification_index(original, {CVE}, publication=True)), 3)
        with self.assertRaisesRegex(ValueError, "dated classification methodology"):
            evidence.classification_index({"schema_version": 1, "records": original["records"]},
                                          {CVE}, publication=True)
        for field in ("snapshot_date", "provenance", "sha256"):
            missing = deepcopy(original)
            missing["records"][0]["sources"][0].pop(field)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source provenance"):
                evidence.classification_index(missing, {CVE}, publication=True)
        for day in ("2026-12-14", "2025-07-11"):
            outside = deepcopy(original)
            outside["methodology"]["predicates"]["l2"]["required_sources"][0]["snapshot_date"] = day
            with self.subTest(day=day), self.assertRaisesRegex(ValueError, "outside the declared window"):
                evidence.classification_index(outside, {CVE}, publication=True)
        different = deepcopy(original)
        different["records"][0]["sources"][0]["snapshot_or_revision"] = "fixture-2"
        with self.assertRaisesRegex(ValueError, "source review does not match"):
            evidence.classification_index(different, {CVE}, publication=True)
        undeclared = deepcopy(original)
        undeclared["methodology"]["predicates"]["l2"].pop("conflict_rule")
        with self.assertRaisesRegex(ValueError, "methodology must document decisions"):
            evidence.classification_index(undeclared, {CVE}, publication=True)
        unreviewed = deepcopy(original)
        unreviewed["methodology"]["predicates"]["l2"]["required_sources"].append({
            "name": "Second fixture", "snapshot_or_revision": "fixture-3",
            "provenance": "Fixture archive", "snapshot_date": "2026-11-27",
            "sha256": sha256(b"second fixture").hexdigest(),
        })
        with self.assertRaisesRegex(ValueError, "source review does not match"):
            evidence.classification_index(unreviewed, {CVE}, publication=True)

    def test_distinct_source_snapshots_and_archive_artifacts_may_have_different_digests(self):
        for field, value in (("snapshot_or_revision", "fixture-2"), ("snapshot_date", "2026-11-19"),
                             ("provenance", "Separate archive artifact")):
            with self.subTest(field=field):
                document = shared_source_document(**{field: value}, sha256=sha256(b"other artifact").hexdigest())
                self.assertEqual(len(evidence.classification_index(document, {CVE}, publication=True)), 3)


class FrozenReplayTests(unittest.TestCase):
    def run_analysis(self, output, mode, seed):
        return subprocess.run([
            sys.executable, "-B", "icfec2027/analysis/evidence_analysis.py",
            "--reports", "analyzed", "--profiles", "aggregated_summary/environmental_cve_profiles.json",
            "--kev", "icfec2027/data/kev.json", "--epss", "icfec2027/data/epss_timeseries.json",
            "--tracker", "icfec2027/data/debian_tracker_subset.json", "--tracker-date", "2026-12-14",
            "--output", str(output), "--mode", mode,
        ], cwd=evidence.REPO, env={**os.environ, "PYTHONHASHSEED": str(seed)}, capture_output=True, text=True)

    def test_frozen_populations_kev_and_deterministic_outputs(self):
        summary = load(Path(evidence.__file__).with_name("evidence_regression.json"))
        expected = summary["results"]
        with TemporaryDirectory() as directory:
            first, second = Path(directory) / "first", Path(directory) / "second"
            for output, seed in ((first, 1), (second, 17)):
                result = self.run_analysis(output, "partial", seed)
                self.assertEqual(result.returncode, 0, result.stderr)
            verified = evidence.verify_output(first)
            checksums = verified["outputs_sha256"]
            self.assertEqual(checksums, evidence.verify_output(second)["outputs_sha256"])
            self.assertEqual(len(verified["inputs_sha256"]), summary["input_hash_index"]["input_count"])
            self.assertEqual(verified["input_index_sha256"], summary["input_hash_index"]["sha256"])
            self.assertEqual(verified["context"]["baseline_revision"], summary["baseline_revision"])
            for name, checksum in checksums.items():
                self.assertEqual(sha256((first / name).read_bytes()).hexdigest(), checksum)
                self.assertEqual(sha256((second / name).read_bytes()).hexdigest(), checksum)
            tables = load(first / "evidence_tables.json")
            self.assertEqual(tables["study"]["population"], expected["distinct_identifiers"])
            self.assertEqual(tables["study"]["identifier_types"], expected["identifier_types"])
            self.assertEqual(tables["study"]["epss_coverage"], expected["epss_coverage"])
            self.assertEqual({day: row["count"] for day, row in tables["study"]["kev_date_added_at_or_before"].items()},
                             expected["kev_date_qualified_counts"])
            self.assertEqual(tables["study"]["context"]["required_evidence"], "incomplete")
            self.assertEqual(tables["study"]["context"]["mode"], "partial")
            inventory = load(first / "inventory.json")
            self.assertEqual(len(inventory["images"]), expected["image_count"])
            self.assertEqual(sum(x["package_finding_count"] for x in inventory["images"].values()),
                             expected["finding_rows"])
            diagnostics = load(first / "diagnostics.json")
            with (first / "kernel_discrepancies.jsonl").open() as stream:
                comparisons = [json.loads(line) for line in stream]
            self.assertEqual(Counter(row["comparison"] for row in comparisons), expected["kernel_comparisons"])
            for image, image_expected in expected["python_3_12_images"].items():
                table = tables["images"][image]
                population, kev_count = image_expected["identifiers"], image_expected["kev_count"]
                self.assertEqual((table["population"], table["l4_kev_catalog"]["count"]), (population, kev_count))
                self.assertEqual(table["identifier_types"]["cve"], image_expected["cves"])
                self.assertEqual(inventory["images"][image]["package_finding_count"], image_expected["finding_rows"])
                for predicate in expected["unavailable_predicates_for_nonempty_populations"]:
                    self.assertEqual(table[predicate]["count"], None if population else 0)
                if image in diagnostics["images"]:
                    diag = diagnostics["images"][image]
                    self.assertEqual(diag["all_identifiers"]["release_coverage"], image_expected["release_coverage"])
                    for cohort, suffix in (("all_identifiers", "all"), ("strict_cves", "strict_cves")):
                        self.assertEqual(diag[cohort]["release_status_on_available_entries"],
                                         image_expected[f"release_status_{suffix}"])
                    self.assertEqual(Counter(row["comparison"] for row in comparisons if row["image"] == image),
                                     image_expected["kernel_comparisons"])
                if image in diagnostics["shortlists"]:
                    self.assertEqual([stage["count"] for stage in diagnostics["shortlists"][image]],
                                     image_expected["shortlist_counts"])
            with (first / "identifiers.jsonl").open() as stream:
                rows = [json.loads(line) for line in stream]
            self.assertEqual([row["identifier"] for row in rows], sorted({row["identifier"] for row in rows}))
            self.assertTrue(all(row["context"] == tables["context"] for row in rows))
            kev_members = {row["identifier"]: row["kev"]["date_added"]
                           for row in rows if row["kev"]["catalog_membership"] == "yes"}
            self.assertEqual(kev_members, expected["kev_catalog_members"])
            self.assertIsNone(diagnostics["images"]["3.12-bullseye"]["all_identifiers"]
                              ["not_fixed_on_complete_release_evidence"]["count"])

    def test_publication_rejects_incomplete_inputs_without_creating_outputs(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "publication"
            result = self.run_analysis(output, "publication", 1)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Publication requires complete l2 classifications", result.stderr)
            self.assertFalse(output.exists())


class PublicationFixtureTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inputs = self.root / "inputs"
        self.reports = self.inputs / "reports"
        self.classifications = self.inputs / "classifications.json"
        self.output = self.root / "results"
        self.arguments = ["--reports", str(self.reports), "--tracker-date", "2026-12-14",
                          "--classifications", str(self.classifications), "--output", str(self.output),
                          "--mode", "publication"]
        profiles = {}
        self.fixture_paths = {}
        for name in sorted(evidence.REPORT_PATHS):
            path = self.reports / name
            path.parent.mkdir(parents=True)
            image = "-".join(name.split("/")[:2])
            findings = [finding(CVE, "apt")] if image in evidence.SHORTLIST_IMAGES else []
            profiles[image] = [{"cve": CVE}] if findings else []
            evidence.write_json(path, report(image, findings))
            self.fixture_paths[f"analyzed/{name}"] = path
        files = {"profiles": profiles, "epss": {day: {} for day in evidence.EPSS_DATES},
                 "kev": catalog(), "tracker": {"apt": {CVE: tracker_entry("open", nodsa="minor")}}}
        for name, content in files.items():
            path = self.inputs / f"{name}.json"
            evidence.write_json(path, content)
            self.arguments.extend([f"--{name}", str(path)])
            self.fixture_paths[evidence.ANALYTICAL_PATHS[name]] = path
        evidence.write_json(self.classifications, classification_document())
        self.trust_fixture = patch.object(evidence, "trusted_index", return_value=(
            {name: sha256(path.read_bytes()).hexdigest() for name, path in self.fixture_paths.items()}, "fixture-index",
        ))

    def invoke(self, expected_error=None, arguments=None):
        args = self.arguments if arguments is None else arguments
        if expected_error is None:
            evidence.main(args)
            return
        with patch("sys.stderr") as stderr, self.assertRaises(SystemExit) as error:
            evidence.main(args)
        self.assertEqual(error.exception.code, 2)
        self.assertIn(expected_error, "".join(call.args[0] for call in stderr.write.call_args_list))

    def test_complete_classifications_flow_through_publication_entry_point(self):
        with self.trust_fixture:
            self.invoke()
            manifest = evidence.verify_output(self.output)
        self.assertEqual(manifest["validation"]["publication_requirements"], "passed")
        self.assertEqual(manifest["context"]["required_evidence"], "complete")
        for stages in load(self.output / "diagnostics.json")["shortlists"].values():
            self.assertEqual([stage["identifiers"] for stage in stages], [[CVE]] * 5)
        self.assertEqual(load(self.output / "evidence_tables.json")["study"]["ssvc_automatable"]
                         ["membership_counts"]["not_applicable"], 1)

    def test_alternative_population_cannot_impersonate_real_study(self):
        self.invoke("Input checksum differs from the preserved July baseline")
        self.assertFalse(self.output.exists())

    def test_frozen_input_mismatches_and_wrong_tracker_date_fail_before_writing(self):
        for name in ("kev", "epss", "tracker"):
            path = self.fixture_paths[evidence.ANALYTICAL_PATHS[name]]
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.subTest(name=name), self.trust_fixture:
                self.invoke(f"baseline: {evidence.ANALYTICAL_PATHS[name]}")
                self.assertFalse(self.output.exists())
            path.write_bytes(original)
        arguments = ["2000-01-01" if arg == "2026-12-14" else arg for arg in self.arguments]
        with self.trust_fixture:
            self.invoke("Expected the documented Debian Tracker snapshot date", arguments)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*")), [])

    def test_invalid_external_classifications_leave_no_completed_output(self):
        original = self.classifications.read_text(encoding="utf-8")
        self.classifications.write_text(original.replace(
            '"classification": "yes"', '"classification": "no", "classification": "yes"', 1,
        ), encoding="utf-8")
        with self.trust_fixture:
            self.invoke("Duplicate JSON object key")
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*")), [])

    def test_conflicting_shared_source_hashes_are_rejected_before_staging(self):
        document = shared_source_document(sha256=sha256(b"conflicting artifact").hexdigest())
        evidence.write_json(self.classifications, document)
        with self.trust_fixture:
            self.invoke("Conflicting classification source SHA-256")
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*")), [])

    def test_consistent_shared_source_is_published(self):
        evidence.write_json(self.classifications, shared_source_document())
        with self.trust_fixture:
            self.invoke()
            manifest = evidence.verify_output(self.output)
        self.assertEqual(manifest["validation"]["publication_requirements"], "passed")
        self.assertEqual(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*")), [])

    def test_failed_write_and_interrupted_rename_do_not_publish(self):
        with self.trust_fixture:
            with patch.object(evidence, "write_jsonl", side_effect=OSError("fixture disk write failure")):
                self.invoke("fixture disk write failure")
            self.assertFalse(self.output.exists())
            incomplete = list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*"))
            self.assertEqual(len(incomplete), 1)
            self.assertFalse((incomplete[0] / evidence.MANIFEST).exists())
            with patch.object(evidence, "rename_noreplace", side_effect=KeyboardInterrupt), \
                    self.assertRaises(KeyboardInterrupt):
                self.invoke()
            self.assertFalse(self.output.exists())
            staging = next(path for path in self.root.glob(evidence.INCOMPLETE_PREFIX + "*")
                           if (path / evidence.MANIFEST).exists())
            with self.assertRaisesRegex(ValueError, "completed canonical analysis"):
                evidence.verify_output(staging)

    def test_concurrent_empty_destination_is_preserved(self):
        rename_noreplace = evidence.rename_noreplace
        competing_stat = None

        def create_destination_then_rename(staging, destination):
            nonlocal competing_stat
            evidence.verify_output(staging, staged_for=destination.name)
            self.assertFalse(destination.exists())
            destination.mkdir(mode=0o700)
            competing_stat = destination.stat()
            rename_noreplace(staging, destination)

        with self.trust_fixture, patch.object(evidence, "rename_noreplace", side_effect=create_destination_then_rename):
            self.invoke(os.strerror(errno.EEXIST))
        self.assertIsNotNone(competing_stat)
        self.assertEqual(self.output.stat(), competing_stat)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(len(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*"))), 1)

    def test_unsupported_atomic_rename_does_not_publish(self):
        def unsupported_rename(*args):
            ctypes.set_errno(errno.EOPNOTSUPP)
            return -1

        with self.trust_fixture, patch.object(ctypes, "CDLL") as libc:
            libc.return_value.renameat2 = unsupported_rename
            self.invoke(os.strerror(errno.EOPNOTSUPP))
            self.assertFalse(self.output.exists())
            with patch.object(sys, "platform", "darwin"):
                self.invoke("Atomic no-replace publication requires Linux renameat2")
            self.assertFalse(self.output.exists())
        self.assertEqual(len(list(self.root.glob(evidence.INCOMPLETE_PREFIX + "*"))), 2)

    def test_completed_output_verification_and_no_overwrite(self):
        with self.trust_fixture:
            self.invoke()
            manifest_path = self.output / evidence.MANIFEST
            original = manifest_path.read_bytes()
            digest = sha256(original).hexdigest()
            manifest = evidence.verify_output(self.output, manifest_digest=digest)
            self.invoke("Output must be a new directory")
            self.assertEqual(manifest_path.read_bytes(), original)
            manifest["outputs_sha256"].pop("inventory.json")
            evidence.write_json(manifest_path, manifest)
            with self.assertRaisesRegex(ValueError, "Manifest checksum mismatch"):
                evidence.verify_output(self.output, manifest_digest=digest)
            with self.assertRaisesRegex(ValueError, "checksum the exact expected data files"):
                evidence.verify_output(self.output)
            manifest_path.write_bytes(original)
            unexpected = self.output / "unexpected.json"
            unexpected.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "exact expected regular file inventory"):
                evidence.verify_output(self.output)
            unexpected.unlink()
            data_file = self.output / "inventory.json"
            data_file.write_bytes(data_file.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "Output checksum mismatch"):
                evidence.verify_output(self.output)
            data_file.unlink()
            with self.assertRaisesRegex(ValueError, "exact expected regular file inventory"):
                evidence.verify_output(self.output)


if __name__ == "__main__":
    unittest.main()
