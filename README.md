# Python container vulnerability study — review artifact

## Reproduce the paper results

From the extracted artifact root, using CPython 3.12:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r icfec2027/requirements.txt
PYTHONDONTWRITEBYTECODE=1 MPLBACKEND=Agg sh icfec2027/run_all.sh
```

Install dependencies before going offline, or use a compatible local wheel
cache. The replay needs no network access, Docker, scanners, or Git. It uses
`matrices.json`, `aggregated_summary/environmental_cve_profiles.json`, and the
four frozen snapshots in `icfec2027/data/`. It replaces the results JSON and
figure outputs under `icfec2027/`, so run it in a copy if you want to keep the
supplied outputs for comparison. The [paper reproduction guide](icfec2027/README.md)
maps the tables and figures to their outputs.

## Data available for review

| Dataset | Contents |
|---|---|
| **July 2025 historical Trivy dataset** | The full source tree contains 36 raw Trivy reports in `analyzed/`, matching Dockerfiles in `downloaded/`, and historical summaries in `aggregated_summary/`. The paper replay uses frozen derivatives, not the raw scans. |
| **Frozen analytical inputs** | The vulnerability profiles and matrices plus EPSS, CISA KEV, Docker Hub size, and Debian Security Tracker snapshots. The fetch scripts document the sources; running them now can return different data. |
| **December 2026 exploratory comparison** | The [report, tables, charts, and comparison code](analysis/exploratory/december-2026-trivy-grype/README.md) are included. The separate December native reports, databases, image archives, and supporting collection evidence are not included. The December results do not feed the paper replay. |

Anonymous GitHub's 8 MB limit can make eight tracked files unavailable:
the six full Bullseye reports in `analyzed/*/bullseye/`, the legacy
`aggregated_summary/environmental_simulation_arrays.npz`, and the exploratory
`cve_details.csv`. None is needed by the paper replay. The exploratory report,
summary tables, and charts remain available; the mirror alone cannot replay the
December comparison or provide the full CVE-level table.
