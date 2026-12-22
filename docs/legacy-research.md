# Legacy research and recovery

## July 2025 acquisition and transformation lineage

- `pyDockerfiles_download.py` acquired the official Python Dockerfiles. The 36
  preserved configurations are in `downloaded/`. The original build and scan
  script, `generate_image_CVEs.py`, is recoverable from the parent of
  `36fc3bb`. The 36 native Trivy reports in `analyzed/` record July 12, 2025 and
  `linux/amd64`; the ICFEC guide identifies Trivy 0.64.1. These reports are the
  original observations.
- `vulnerabilities_agregator.py` represents the raw-report-to-summary step.
  There are 36 `aggregated_summary/<python>/<variant>/summary.json` files.
  `build_vulnerabilities_matrices.py` represents the summary-to-matrix step.
  The recorded native severity counts agree across the reports, summaries, and
  `matrices.json`. That agreement does not establish the provenance of every
  legacy risk estimate stored alongside the counts.
- `extract_environmental_data.py` and its `cvss_environmental_math.py` helper
  represent the separate path from the July reports through CVSS vector
  conversion and EPSS and KEV enrichment to
  `aggregated_summary/environmental_cve_profiles.json`. The restructuring audit
  checked all 24,682 ordered rows against the reports and converter, and the
  stored EPSS and KEV fields against the frozen paper inputs. The offline
  ICFEC runner reads the profile and matrix as frozen inputs.
- Git anchors for the lineage include `0eeea1f` and `bff8c28` (scan and
  aggregation), `5a71464` and `96840e2` (matrix and earlier CVSS/EPSS
  processing), `8ad10aa` and `36fc3bb` (environmental profiles and methodology
  transition), and `d68aee6` (the frozen ICFEC reproduction). The parent of
  `36fc3bb` also contains the former `epss_api.py`, validation-table script,
  and `aggregated_summary/cvss_epss_profiles.json`.

The historical acquisition and conversion scripts are provenance records.
The aggregator imports a helper that was removed from the active tree, the
matrix builder invokes package installation on import, and the profile
extractor searches recursively, fetches live data, and overwrites its output.
The former `play.sh` launcher was removed: it called a deleted scan script and
omitted the `.py` suffix on the aggregator. Use the
[ICFEC guide](../icfec2027/README.md) for the current offline workflow.

## Former environmental analysis

The earlier workflow used image-level exposure derived from EPSS to set
bounds on triangular CVSS exploitability distributions. It propagated
per-finding moments into an approximate image-level risk distribution using a
normal approximation, then used seeded draws for plots. Companion scripts
produced aggregate-risk tables, prioritization comparisons, sensitivity plots,
and a stress report from hypothetical changes in EPSS.

The model depends on its input snapshots, distribution and independence
assumptions, and the report's findings as the input unit. Its rankings and
stress scenarios are conditional model outputs. The files are present in the
verified checkpoint at their original paths. They are also retained together
in the repository: none of the documented offline ICFEC, December collection,
or scanner comparison entry points uses their generated outputs, but their
relationship to earlier manuscript revisions and the evidence-ladder
investigation is unresolved. The shared CVSS helper is required by the
preserved profile extractor.

## Archived inventory

| Stage | Scripts at repository root | Tracked outputs under `aggregated_summary/` |
|---|---|---|
| Environmental model | `MC_simulation_environmental.py`, `cvss_environmental_math.py` | `analytical_clt_summary.json`, `environmental_simulation_arrays.npz`, `estimated_risks_export_environmental.json`, `risk_classifications_environmental.json` |
| Tables and prioritization | `generate_environmental_tables.py`, `generate_cicd_prioritization.py` | `actionable_remediation.json` |
| Visualization | `plot_environmental_kde.py`, `plot_environmental_results.py` | `family_risk_densities_kde.png`, `ecosystem_risk_dispersion_boxplot.png` |
| Sensitivity and drift | `plot_sensitivity_lambda.py`, `run_exploit_drift_study.py` | See the supplementary files below. |

The checkpoint's supplementary archive preserves these ignored files:

- `main_icfec.tex`
- `Plots_Environmental/lambda_sensitivity_analysis.png`
- `aggregated_summary/analytical_risk_ranking_barchart.png`
- `aggregated_summary/environmental_tables_latex.tex`
- `aggregated_summary/exploit_drift_report.txt`
- `aggregated_summary/sensitivity_table_latex.tex`
- `aggregated_summary/table_lambda_sensitivity.tex`

The root `drift_report.txt` is tracked and retained. It and the ignored
`aggregated_summary/exploit_drift_report.txt` describe different cases; the
current script's output path identifies the latter. The precise origin of the
root report and the relationship between the two sensitivity tables still
need clarification. The earlier `151 of 411` denominator and the original
evidence-ladder and short-list classifications and intermediates have not been
recovered. The legacy prioritization output is a provenance lead; a link to
those figures has yet to be established.

## Recover the original files

The local annotated tag `archive/pre-research-restructuring` points to
`9a50179a784142d496ee8bb4db2e0e630aa33d55`. Obtain the controlled
`python-containers-pre-restructuring-*` checkpoint corresponding to that tag.
Its `RESTORE.md` identifies the linked full and complementary backups and the
bundle and archive verification procedure:

```sh
CHECKPOINT=/path/to/pre-restructuring-checkpoint
RESTORE=/path/to/new-linux-restore-directory
(cd "$CHECKPOINT" && sha256sum --check --strict SHA256SUMS) &&
sh "$CHECKPOINT/restore.sh" "$CHECKPOINT" "$RESTORE"
```

The tagged Git tree and supplementary files recover under
`$RESTORE/Python-Dockerfiles--Monte-Carlo-Analysis/` at their original
repository-relative paths. The separate original scanner comparison restores
alongside it. `git-tree.sha256` and `scientific-files.sha256` record the bytes
at those paths. Consult [December data access](december-2026-data-access.md)
for the existing external reports-only distribution.
