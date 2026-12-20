# Exploratory Trivy–Grype comparison, December 2026

This comparison covers the 36 authoritative `linux/amd64` images in
`python-containers-december-2026-reconstruction`: six Python labels across six
OS variants. The historical label **`3.14-rc`** corresponds to the actual built
version **`3.14.0b4`** in all six variants. Trivy `0.77.0` and Grype `0.124.0`
used the archived December 2026 database snapshots. These results are
exploratory and do not establish either scanner as ground truth.

## Inputs and reproduction

Full replay requires the December collection's `collection-catalog.json` (SHA-256
`fe5838e3f193b531066143c14b9c5b97db8017fb2cf174a04865b0b4315656cf`).
The script resolves the catalog's relative paths against the catalog directory
and reads only the authoritative entries and their recorded evidence. It needs
the audit, Trivy and Grype JSON reports, command journals, validation and stage
records, and run-level database identity and source-status metadata. These
inputs are not included in the review mirror, and the separate reports-only
handoff lacks some of the required evidence. The [dataset note](../../../docs/december-2026-data-access.md)
explains what is available. The instructions below document replay for readers
with the full collection and a Git checkout. Reviewers can inspect the included
report, summary CSVs, and charts without replaying the comparison.

With Python 3.11+ and Git, set the local paths below. The working directory can
be anywhere. The script works offline and invokes no scanners or Docker. It
creates a new output directory outside both the dataset and repository.

```sh
REPO=/path/to/checked-out-repository
CATALOG=/path/to/verified-collection/collection-catalog.json
OUTPUT=/path/to/new-output-directory
ANALYSIS="$REPO/analysis/exploratory/december-2026-trivy-grype"

python3 -B "$ANALYSIS/compare_scanners.py" \
  --catalog "$CATALOG" --repository "$REPO" --output "$OUTPUT"

(cd "$ANALYSIS" && sha256sum --check --strict SHA256SUMS)
(cd "$OUTPUT" && sha256sum --check --strict SHA256SUMS)
for table in per_image_totals per_image_severity severity_agreement cve_details comparison_by_variant; do
  cmp "$ANALYSIS/$table.csv" "$OUTPUT/$table.csv" || exit 1
done
```

## Counts and severity

- The counting unit is a distinct primary CVE ID per image and scanner. Trivy
  uses `VulnerabilityID`; Grype uses `vulnerability.id` from `matches`. Non-CVE
  advisories and related IDs are excluded, and aliases are not normalized.
- Shared and exclusive membership is determined before comparing severity.
  Each severity has scanner totals, shared counts by each scanner's severity,
  a same-severity count, and scanner-exclusive counts. The full severity
  agreement matrix includes zero cells.
- For conflicting classifications in one scanner and image, take the highest
  recognized native severity: Critical > High > Medium > Low > Negligible.
  Unknown and Missing are separate; a scanner without a finding has a blank
  severity. Other native labels are preserved. Original values and occurrence
  counts, missing fields, and conflict flags are retained in the detail table.
  No CVSS scores are recalculated.
- Variant summaries give sums, means, and ranges over six images. A CVE
  occurring in several images contributes once to each image in pooled counts.

## Published files

| File | Contents |
| --- | --- |
| [`report.md`](report.md) | Principal results and tables for all 36 images |
| [`per_image_totals.csv`](per_image_totals.csv) | Scanner totals, shared/exclusive counts, union, and severity conflict counts by image |
| [`per_image_severity.csv`](per_image_severity.csv) | Per-image severity counts, shared marginals and diagonal, and exclusive counts |
| [`severity_agreement.csv`](severity_agreement.csv) | Trivy × Grype severity cells for shared CVEs by image |
| [`cve_details.csv`](cve_details.csv) | CVE membership, selected severities and original native classifications |
| [`comparison_by_variant.csv`](comparison_by_variant.csv) | Descriptive statistics for six OS variants |
| [`charts/`](charts/) | Six grouped severity charts and three shared/exclusive views, in SVG |
| [`compare_scanners.py`](compare_scanners.py) | Standard-library comparison and validation script |
| [`validation.json`](validation.json) | Original run validation, catalog and report provenance, and publication replay checks |
| [`SHA256SUMS`](SHA256SUMS) | SHA-256 manifest for the published files |

The review validation record preserves catalog-relative provenance, checksums,
timestamps, scanner options, and validation outcomes. It omits host paths and
source repository revisions. A local replay records fuller provenance and is
not part of the review artifact.

The review mirror may omit the 10,461,972-byte `cve_details.csv`. The manifest
covers the complete set, so strict verification requires this file. To check
only files present in the mirror download, use GNU
`sha256sum --check --strict --ignore-missing SHA256SUMS` from this directory.
