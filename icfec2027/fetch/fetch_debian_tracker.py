"""Download the Debian security tracker export and keep only the CVEs that appear in the scan results.

The full export (https://security-tracker.debian.org/tracker/data/json) is about 100 MB;
the subset written to data/debian_tracker_subset.json has the same structure
({source_package: {cve: entry}}) restricted to the dataset's CVEs.
"""
import json, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
REPO = HERE.parent
prof = json.load(open(REPO / "aggregated_summary/environmental_cve_profiles.json"))
cves = {x["cve"] for rows in prof.values() for x in rows}
T = json.load(urllib.request.urlopen("https://security-tracker.debian.org/tracker/data/json", timeout=300))
sub = {}
for pkg, entries in T.items():
    for c, e in entries.items():
        if c in cves:
            sub.setdefault(pkg, {})[c] = e
json.dump(sub, open(HERE / "data/debian_tracker_subset.json", "w"), separators=(",", ":"), sort_keys=True)
print(len(sub), "source packages,", sum(len(v) for v in sub.values()), "entries")
