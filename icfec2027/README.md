# Paper analysis and reproduction

This folder reproduces the paper's numbers, tables, and figures from frozen inputs:
`aggregated_summary/environmental_cve_profiles.json`, `matrices.json`, and the four
snapshots in `icfec2027/data/`. The July 2025 Trivy reports and Dockerfiles document
the collection but are not read by the analysis scripts.

## Quick start

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r icfec2027/requirements.txt
PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg sh icfec2027/run_all.sh
```

Run from the artifact root. Dependency installation can use an offline wheel cache;
the analysis itself runs offline and regenerates outputs in this directory. Compare
the results JSON and figure CSVs with the supplied copies. In `tracker_results.json`,
equally frequent source packages can appear in a different order or trade places at
the top-15 cutoff because the ranking has no secondary sort key. Counts are unaffected;
the supplied JSON records the original ordering. PDF bytes can vary by environment;
compare the plotted values in `figures/data/`.

## Layout

| Path | Content |
|---|---|
| `data/epss_timeseries.json` | EPSS score of every CVE in the dataset at 22 weekly snapshots, 23 Jul to 13 Dec 2026 (FIRST EPSS API). The analysis uses 23 Jul 2026 as $t_0$. |
| `data/kev.json` | CISA Known Exploited Vulnerabilities catalog, version 2026.12.11. |
| `data/hub_sizes.json` | Compressed size per architecture (amd64, arm64, armv7) and last-update date of each `python` tag on Docker Hub, queried 14 Dec 2026. |
| `data/debian_tracker_subset.json` | Debian security tracker export of 14 Dec 2026, restricted to the CVEs in the dataset (the full export is about 100 MB). |
| `fetch/` | Scripts that download the four snapshots above. Re-running them today gives newer data, not the paper's. |
| `analysis/analysis.py` | Per-image unique CVEs, CVSS bands, sizes, two-way ANOVA, Jaccard overlap, EPSS over time, KEV, triage workloads → `results/results.json`. |
| `analysis/tracker_analysis.py` | Kernel share, source packages, CVE age, bookworm status (fixed, unimportant, no DSA, other) → `results/tracker_results.json`. |
| `figures/make_figures.py` | Regenerates the five figures: matplotlib PDFs in `figures/out/`, plotted values in `figures/data/*.csv`, and the pgfplots coordinates used in the paper in `figures/pgfplots/*.tex`. |
| `results/` | Output of the two analysis scripts, as used in the paper. |

## Where each paper element comes from

| Paper element | Source |
|---|---|
| Table II (per-variant summary), Table III (all 36 images) | `results.json` → `images` |
| Fig. footprint (size vs. CVEs), Spearman ρ | `results.json` → `images`, `size_unique_spearman` |
| Table ANOVA | `results.json` → `anova_unique`, `anova_log_unique`, `anova_cvss_ge7` |
| Jaccard values, slim ⊂ full, Python-release differences | `results.json` → `jaccard_within_variant_min`, `slim_in_full`, `bookworm_bullseye_jaccard`, `py_delta` |
| Fig. kernel, Table source packages | `tracker_results.json` → `kernel_split`, `source_packages_312` |
| Fig. CVE age | `tracker_results.json` → `age_share_312` |
| Fig. bookworm status, "what a rebuild fixes" | `tracker_results.json` → `status_312`, `fixed_share_bookworm` |
| Kernel CVEs vs. CVSS and EPSS | `tracker_results.json` → `kernel_signals_312` |
| Table top EPSS, Fig. EPSS over time | `data/epss_timeseries.json`, `results.json` → `epss_global`, `top_epss_t1`, `series_ge01` |
| KEV case study (CVE-2025-48384) | `results.json` → `kev_cases` |
| Table triage workloads | `results.json` → `triage` (`flagged_mean`) |

## Definitions

* **Unit of analysis**: unique CVE identifier per image (Trivy reports one finding per package and CVE).
* **Unscored**: CVEs without a CVSS v3 vector; the original pipeline stored them with a placeholder
  score of 5.0, which the scripts detect and report separately.
* **Kernel CVE**: every Debian source package listed for the CVE in the tracker starts with `linux`.
  In these images the only binary from the kernel source is `linux-libc-dev` (kernel headers).
* **Status in bookworm**: a CVE is *fixed* when all bookworm entries of all its source packages are
  resolved (a rebuild removes it); otherwise it is classified by its open entries. TEMP identifiers are
  not looked up in the tracker (`INCLUDE_TEMP` in `tracker_analysis.py`).

## Dates

Scan: mid-July 2025, Trivy v0.64.1 on linux/amd64. EPSS: 23 Jul to 13 Dec 2026. KEV: catalog 2026.12.11.
Debian tracker and Docker Hub: 14 Dec 2026.
