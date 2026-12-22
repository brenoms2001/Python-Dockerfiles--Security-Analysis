# Offline evidence analysis

This standalone analysis reads the 36 original July 12, 2025 Trivy image reports
and the frozen ICFEC inputs. It requires Python 3.10+ and the standard library.
The December 2026 image reconstruction is a separate dataset; the December
enrichment snapshots below are joined to identifiers from the July reports.
Both modes require the same July cohort and frozen inputs. The
[versioned input index](evidence_inputs.json) records SHA-256 hashes of the
40 Git blobs at `a813a577390e39e4ec456b1d208626e21f5185e4`, using repository-relative
keys. It is shipped with the analysis and is never learned from caller-supplied
files. Byte-identical copies at other paths are accepted. The
[regression summary](evidence_regression.json) records the verified partial
results and their counting and snapshot metadata.

## Reproduce the partial analysis

Run from the repository root, with `/tmp/opencode` already available (or
substitute an existing directory outside the repository and input directories):

```sh
RUN=$(mktemp -d /tmp/opencode/icfec-evidence.XXXXXXXX)
status=0
python3 -B icfec2027/analysis/evidence_analysis.py \
  --reports analyzed \
  --profiles aggregated_summary/environmental_cve_profiles.json \
  --kev icfec2027/data/kev.json \
  --epss icfec2027/data/epss_timeseries.json \
  --tracker icfec2027/data/debian_tracker_subset.json \
  --tracker-date 2026-12-14 \
  --mode partial --output "$RUN/results" >"$RUN/analysis.log" 2>&1 || status=$?
printf '%s\n' "$status" >"$RUN/exit_code"
printf 'Run directory: %s\n' "$RUN"
test "$status" -eq 0
```

Verify the result checksums before reusing the run:

```sh
python3 -B icfec2027/analysis/evidence_analysis.py verify "$RUN/results"
```

For archived results, keep the directory basename (`results` in this example)
and verify the manifest against its separately retained digest as well:

```sh
python3 -B icfec2027/analysis/evidence_analysis.py verify \
  "$RUN/results" --manifest-sha256 "$ARCHIVED_MANIFEST_SHA256"
```

The digest must come from a trusted archive receipt. Verifying the result
without it checks the file inventory, completion metadata, and data checksums
recorded by the manifest. It does not authenticate a manifest that was replaced
together with its data. The verifier handles the current output format; retain
the original receipt alongside an earlier-format archive.

Run the tests with `python3 -B -m unittest discover -s icfec2027/tests -v`.
The suite replays the frozen inputs under two hash seeds and uses synthetic
fixtures to exercise the validation gate, staged publication, and tamper detection.

## Inputs and counting rules

- **Trivy:** Read `<reports>/<python>/<variant>/trivy-image.json`. The six
  Python labels and six variants must occupy the exact 36 expected paths.
  Report bytes, including all metadata, must match the baseline. The script
  also checks the full timezone-aware timestamp and its local July 12 calendar
  date, artifact name and type, report schema, `linux/amd64` image configuration,
  image creation time, Python version, OS metadata and package section, and
  distinct local image identities and matching tags and digests. `3.14-rc` is
  the historical label for the image with Python `3.14.0b4`. The local Trivy
  records do not establish an upstream registry manifest digest, and the
  original Trivy database identity is unavailable. Exact agreement with the
  frozen profiles is required for image membership and per-image identifier
  multiplicities. A finding is a
  row under `Results[].Vulnerabilities`; findings from multiple packages and
  sections are retained with zero-based section and row locators. The population
  counts each exact `VulnerabilityID` once per image and once in the study-wide
  union. `VendorIDs` are retained as reported aliases, without expanding or
  merging the population. A strict CVE matches `CVE-[0-9]{4}-[0-9]{4,}`; a
  Debian TEMP identifier matches `TEMP-[0-9]{7}-[0-9A-F]{6}`. Other nonempty
  identifier strings are retained and labelled `unexpected`. Report sections,
  package identity/version fields and Trivy data-source identifiers are preserved
  in `identifiers.jsonl`. The profiles serve as an inventory check, independent of
  their legacy numeric enrichment fields.
- **EPSS:** FIRST snapshots on the 21 weekly dates from 2026-07-23 (`t0`)
  through 2026-12-10, plus 2026-12-13 (`t1`). Scores must be finite JSON
  numbers in `[0, 1]` keyed by strict CVE identifiers. An absent score becomes
  `null`; explicit zero is a score. The historical `0.0001` profile fallback
  is not applied.
- **KEV:** L4 measures exact membership in CISA catalog **2026.12.11**.
  The separate date-qualified predicate requires catalog membership *and*
  `dateAdded <= cutoff` (inclusive). The cutoffs are 2025-07-12, 2026-07-23
  and 2026-12-13. Each calculation uses the same frozen catalog, so a
  date-qualified result does not reconstruct a historical catalog or cover
  additions after the frozen catalog's release. `no` means absent from the
  stated catalog or outside the cutoff; non-CVEs are `not_applicable`.
  The catalog is pinned to the released snapshot and cannot contain entries
  with dates added after release.
- **Debian Tracker:** The subset has no embedded snapshot date, so
  `--tracker-date` must match the documented date, 2026-12-14. The pinned
  bytes establish the export's identity; the date is documented provenance,
  not a timestamp inferred from the export. Look up exact
  identifiers by source package. The tracked `kernel_only` rule is true when
  there is at least one tracker source package and every source name starts
  with `linux`. Mixed source mappings are `no`; no mapping is `unknown`.
  The **alternative image-package rule** is true when all Trivy findings
  for the identifier in that Debian image are from the Debian
  `linux-libc-dev` binary. A known different package or ecosystem is `no`;
  unresolved package identity without a counterexample is `unknown`.
  This test concerns the findings in that image, rather than all packages
  associated with the identifier in Debian.
- **Debian release status:** Evaluate the image's own release. For each
  identifier, gather all available entries for that release across tracker
  source packages. With no entries, classify `missing_release`. With all
  available entries `resolved`, classify `fixed`. Otherwise, inspect the
  non-resolved entries. If all have urgency `unimportant`, classify
  `unimportant`; otherwise, if any carries `nodsa`, classify `no_dsa`;
  otherwise classify `other`. This follows the tracked status precedence,
  including non-resolved states other than `open`. The per-identifier record
  lists the release entries, sources lacking entries, and whether coverage is
  `complete`, `partial`, or `missing`. Tracker mapping is recorded separately,
  so an unmapped identifier differs from a mapped identifier without release
  entries. Release status values and supplied release metadata are validated
  before classification. Status categories computed over partial entries are
  diagnostic only. The frozen export has no Bullseye release entries.
  A Tracker status describes the snapshot; removal from a later image would
  require evidence from that image.

## Optional classification input

Pass `--classifications /path/to/classifications.json` to use adjudicated
identifier-level classifications. Both schema versions have a `records` array with
at most one record per `(identifier, predicate)`. The predicates are `l2`
(public proof-of-concept evidence), `l3` (runnable evidence), and
`ssvc_automatable` (the SSVC Automatable decision point). Schema version 1 is
accepted in partial mode and does not validate temporal provenance. The
following is a schema 1 example with a synthetic identifier and source:

```json
{
  "schema_version": 1,
  "records": [
    {
      "identifier": "CVE-2099-1234",
      "predicate": "l2",
      "classification": "unknown",
      "coverage": "partial",
      "sources": [{"name": "Example source", "snapshot_or_revision": "example-revision"}],
      "reason": "The second source was not available."
    }
  ]
}
```

- Use exact identifiers from the report inventory. Include the source `name`
  and `snapshot_or_revision` for each source used. Additional provenance fields
  within a record can be carried through.
- Use `coverage: complete` when the sources and adjudication required for that
  predicate were covered; `partial` when only some were covered; or `missing`
  when there is no coverage. Sources are required for `complete` or `partial`.
  Give a `reason` for partial or missing coverage, `unknown`, and
  `not_applicable`. Absence of a record means `unknown` with `missing` coverage.
- `yes` means affirmative evidence and can be witnessed with partial coverage.
  `no` means an explicit negative under the stated methodology with complete
  coverage. `not_applicable` is a documented exclusion with complete coverage
  of the applicability decision. `unknown` also covers an unresolved
  classification after source review. Missing coverage can only be `unknown`.
- L2, L3, L4, and SSVC Automatable are independent predicates. Their
  memberships may overlap. L2-or-L3 takes the union of affirmative records;
  one `yes` is sufficient for inclusion, and an unresolved membership remains
  `unknown` when there is no `yes`. CVSS and EPSS supply no such classifications.
  L1 and image-specific L5 are outside the scope of this extension.

### Publication provenance (schema 2)

Use `schema_version: 2` and add a top-level `methodology` object with a `name`,
a `revision`, and a `predicates` object keyed by all three predicate names.
Each predicate declares:

| Field | Required content |
|---|---|
| `evidence_as_of` | ISO calendar date between 2025-07-12 and EPSS `t1` (2026-12-13), inclusive. This is the extension's publication window; it does not establish the unknown manuscript methodology. |
| `adjudication_rule`, `applicability_rule`, `conflict_rule` | Documented rules for decisions, exclusions, and conflicting evidence. |
| `required_sources` | Nonempty list of sources, uniquely named within the predicate. Each source has `name`, `snapshot_or_revision`, `snapshot_date`, `provenance` (an archive reference), and `sha256` (the archived source artifact's SHA-256). |

Source dates range from the July scan date through the relevant predicate's
as-of date. Sources and predicates may use different dates within that window.
Across predicate rosters, the same combination of source name, revision,
snapshot date, and archive reference must declare the same SHA-256.
Each reviewed source on a record must match its predicate's roster. A
`complete` record must account for every required source, including when
documenting inapplicability. Publication records must explain their decision
in `reason`. Keep the original source snapshots and adjudication records
with the archive: the offline gate validates the declared metadata and roster
coverage, but cannot establish the accuracy of external adjudications or
authenticate the source artifacts identified by those declarations.

## Outputs and publication gate

| File | Contents |
|---|---|
| `inventory.json` | Sorted study union and per-image lists, package finding counts, report locators, and available image identity. |
| `identifiers.jsonl` | One record per exact identifier, with image membership and findings, EPSS, KEV, Tracker, and optional classifications. |
| `evidence_tables.json` | Per-image and study-wide identifier counts, independent evidence counts, `membership_counts`, `source_coverage_counts`, and `evidence_completeness`. A predicate's count is `null` and `unavailable` if any required membership is unknown. An empty image population has a valid count of zero. |
| `diagnostics.json` | Standalone Debian filter counts over the base populations, first over all identifiers and then over strict CVEs only; status tallies classify the available entries and list missing and partial coverage. Also contains the two Python 3.12 Bookworm shortlist transformations. |
| `kernel_discrepancies.jsonl` | Per-image identifier comparisons marked `disagreement` when both definitions are known and differ, or `not_comparable` when either definition is unknown. Includes tracker sources and reported package names. |
| `manifest.json` | Exact data-file hashes, canonical input hashes and actual paths, source revision and working-tree status, invocation and platform, snapshot metadata, UTC timestamps, and validation status. For a classification input, it records that file's hash and declared methodology. |

Data files retain deterministic ordering for identical inputs at the same
paths; manifest timestamps and other run-specific metadata vary. The output
directory must be new, with an existing parent, outside the repository and
input directories (including the directory containing any classification file).
JSON inputs reject duplicate keys and nonfinite numbers. Once all inputs are
validated, the writer builds and verifies the bundle under a sibling
`.icfec-evidence-incomplete-*` directory, then publishes it with Linux
`renameat2(RENAME_NOREPLACE)`. The rename exposes the completed bundle at once
and refuses any existing destination, including one created concurrently.
Publication fails if the platform, C library, kernel, or filesystem does not
support the operation. Interrupted staging directories are retained for
diagnosis and are rejected by the completion verifier. A completed bundle has
exactly five data files and a manifest that verifies all five.

Aggregate tables and JSONL records carry a `context` with the study, mode,
required-evidence status, classification-provenance status, and publication
validation. A logically determinate predicate may have an available count
while its `evidence_completeness` remains `incomplete`. For example, a positive
L2 determines L2-or-L3 membership even if L3 is unknown; union source coverage
is complete only if both reviews are complete. A complete count of catalog
membership is scoped to the frozen KEV snapshot.

The shortlist starts with all inherited identifiers for **3.12 Bookworm**
and **3.12 slim Bookworm**, then keeps L2-or-L3 members, excludes tracker
kernel-only identifiers, excludes tracker `fixed`, and excludes tracker
`unimportant`. The two release-status filters require complete release
coverage for the remaining candidates. Each available stage gives sorted
retained and removed identifiers that reconcile to the previous stage. If
required membership cannot be decided, the stage and its dependents are
`unavailable` with `null` counts and memberships. The standalone Debian counts
are not substitutes for these conditional stages. Each stage reports review
coverage for its candidate population and propagates any earlier incompleteness.
SSVC is an independent reported predicate and does not select shortlist members.

To request publication-mode validation, repeat the command with a new output
directory, `--mode publication`, and a schema 2
`--classifications /path/to/classifications.json`. Publication mode requires
complete, determinate L2, L3 and SSVC classifications across all 1,802 study
identifiers (documented inapplicability is allowed) and complete coverage for
the required shortlist decisions in both Bookworm images. It exits with code 2
before staging outputs if required evidence is incomplete or invalid.

## Reproduced and unresolved

The 36 reports contain **24,682** finding rows and **1,802** distinct identifiers:
**1,796** strict CVEs and **six** Debian TEMP identifiers. EPSS `t0` covers
**1,784** (**18** missing); `t1` covers **1,782** (**20** missing).
The only study identifier in the frozen KEV catalog is **CVE-2025-48384**,
added 2025-08-25. It is present in both full Python 3.12 Debian images. The
scan-date-qualified KEV count is zero; the `t0` and `t1` counts agree with the
frozen catalog count.

| Python 3.12 variant | All identifiers | Strict CVEs | L4 |
|---|---:|---:|---:|
| Bookworm | 973 | 967 | 1 |
| Bullseye | 1,598 | 1,592 | 1 |
| Slim Bookworm | 53 | 49 | 0 |
| Slim Bullseye | 66 | 62 | 0 |
| Alpine 3.21 | 0 | 0 | 0 |
| Alpine 3.22 | 0 | 0 | 0 |

For all identifiers in full/slim Bookworm, observed `fixed` categories
number 583/11 and `unimportant` categories 201/34. Restricting to strict CVEs
yields 583/11 and 195/30, respectively. The legacy status table retained all
identifiers in the denominator while omitting TEMP from Tracker lookup; it
therefore placed TEMP in the missing category. Missing or partial release
coverage is explicit in both cohorts. For Python 3.12, the full Bookworm and
Bullseye images have 5 and 11 known kernel-rule disagreements and 10 and 16
not-comparable identifiers, respectively. Each slim Debian image has one
not-comparable identifier and no known disagreements.

The nonempty-image L2, L3 and SSVC counts are unavailable in the frozen
inputs. Only the initial shortlist populations are reproduced. The reported
sequences **973 → 137 → 111 → 101 → 17** and **53 → 23 → 23 → 19 → 3** remain
claims to investigate. To assess them, the authors still need to supply:

- The original per-identifier L2 and L3 classifications, their exact source
  snapshots or revisions, coverage, identifier matching, and method for
  adjudicating source disagreements and references that do not target a CVE.
- The original SSVC Automatable decisions, snapshot or revision, adjudication
  rules, and coverage, including the treatment of uncovered identifiers.
- Original L2-or-L3 membership and retained/removed identifiers for each
  shortlist stage; the intended treatment of TEMP, unmapped or mixed-source
  identifiers, and absent or partial release records; and which kernel-only
  definition was used. The supplied publication gate uses the conservative
  rules above until those decisions are documented.

### Separate CVSS follow-up

Open discrepancy: **132 versus 261** for CVSS ≥ 7 on Python 3.12 full
Bookworm. The tracked historical `results.json` reports 132 (123 high and
9 critical). The provenance and counting or scoring method behind the
alternative 261 need to be established separately. This analysis does not
recompute CVSS.

For the exact audited run, retain the complete result bundle, manifest receipt,
command log, exit code, and source identity in an external analysis archive.
The detailed per-identifier and inventory files are reproducible from the
pinned source and inputs; the repository keeps the compact regression summary
and trusted input index. Original external adjudications, if supplied later,
require their own archival provenance and cannot be regenerated from this study.
