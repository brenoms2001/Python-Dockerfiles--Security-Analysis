#!/bin/sh
# Recompute every result and figure from the snapshots in data/ (no network access needed).
# Run from the repository root:  sh icfec2027/run_all.sh
set -e
python3 icfec2027/analysis/analysis.py
python3 icfec2027/analysis/tracker_analysis.py > /dev/null
python3 icfec2027/figures/make_figures.py
