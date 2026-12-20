# December 2026 reconstruction and review access

The December experiment reconstructed 36 `linux/amd64` configurations and
recorded 108 native JSON reports: 36 each from Trivy **0.77.0**, Grype
**0.124.0**, and Syft **1.58.0**. It used December scanner database snapshots
and an explicit Bullseye security archive transformation. The historical
configuration label `3.14-rc` corresponds to built Python **3.14.0b4**.

This review artifact includes the
[exploratory Trivy–Grype comparison](../analysis/exploratory/december-2026-trivy-grype/README.md),
including the report, summary tables, charts, and analysis code. It does not
distribute the separate reports-only archive or the full collection evidence.
The reports-only archive lacks the command journals, stage results, and Git
status evidence required by the comparison, even though it contains the native
reports. `tools/verify_reports.py` verifies the original archive contents after
extraction; it is not a verifier for this review artifact.

The July 2025 Trivy reports in `analyzed/` and their analytical derivatives are
a separate historical dataset. Use the [paper reproduction guide](../icfec2027/README.md)
to recompute the paper results from frozen inputs without the December data.
