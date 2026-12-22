# Python container research repository

## July 2025 data and transformation lineage

[`downloaded/`](downloaded/) holds the 36 historical Python Dockerfiles and
[`analyzed/`](analyzed/) holds their native Trivy reports. The per-image
summaries in [`aggregated_summary/`](aggregated_summary/) feed
[`matrices.json`](matrices.json). The environmental CVE profiles preserve a
separate enrichment of the July reports. See [legacy research and recovery](docs/legacy-research.md)
for the acquisition and transformation lineage, earlier methodology, and
archived files.

## ICFEC 2027 offline analysis

Follow the [ICFEC 2027 reproduction guide](icfec2027/README.md). In a scratch
checkout, install the pinned [`icfec2027/requirements.txt`](icfec2027/requirements.txt)
and run `sh icfec2027/run_all.sh` from the repository root. It regenerates the
implemented results and figures from the frozen matrix, environmental CVE
profiles, and four snapshots in `icfec2027/data/`. The `fetch/` scripts document
snapshot acquisition; the offline runner does not call them.

## December 2026 collection

[`collection/`](collection/README.md) documents the separate reconstruction
pipeline, provenance records, and mocked tests. The December collection has
native Trivy, Grype, and Syft reports for 36 configurations. It is separate
from the July observations used by the offline ICFEC runner.

## Exploratory Trivy–Grype comparison

The [published comparison](analysis/exploratory/december-2026-trivy-grype/README.md)
contains the report, tables, charts, validation record, and checksum manifest.
Its offline replay needs the original December catalog and full-evidence
inputs identified in that guide. The original local comparison run is
preserved separately in the controlled checkpoint.

## External datasets and controlled archives

See [December data access](docs/december-2026-data-access.md) for the
reports-only handoff and its [offline verifier](tools/verify_reports.py).
The full experiment and the pre-restructuring preservation checkpoint are
held in controlled archives outside Git; see
[recovery instructions](docs/legacy-research.md#recover-the-original-files).
