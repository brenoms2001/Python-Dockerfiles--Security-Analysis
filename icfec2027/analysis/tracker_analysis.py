"""Composition and fixability of the inherited CVEs (RQ3), using the Debian security tracker.

Usage (from the repository root): python3 icfec2027/analysis/tracker_analysis.py
Reads the scan results, data/debian_tracker_subset.json and data/epss_timeseries.json;
writes results/tracker_results.json.

Definitions used in the paper:
- kernel CVE: every Debian source package that the tracker lists for the CVE starts with "linux"
  (in these images the only binary from the kernel source is linux-libc-dev);
- status in bookworm (December 2026), per CVE, over all bookworm entries of its source packages:
  fixed       = every entry is resolved (a rebuild removes the CVE),
  unimportant = every open entry has urgency "unimportant",
  no DSA      = some open entry carries a "no DSA" decision,
  other       = any other open state, no entry = no bookworm entry in the tracker.
"""
import collections, json, statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
repo = HERE.parent
prof = json.load(open(repo / "aggregated_summary/environmental_cve_profiles.json"))
T = json.load(open(HERE / "data/debian_tracker_subset.json"))
epss_t0 = json.load(open(HERE / "data/epss_timeseries.json"))["2026-07-23"]

PY = ["3.9", "3.10", "3.11", "3.12", "3.13", "3.14-rc"]
DEB = ["bookworm", "bullseye", "slim-bookworm", "slim-bullseye"]
S = {img: {x["cve"] for x in rows} for img, rows in prof.items()}
info = {x["cve"]: x for rows in prof.values() for x in rows}
# The paper looks up CVE identifiers only. The six Debian TEMP identifiers also have tracker
# entries (mostly "unimportant"); set INCLUDE_TEMP = True to classify them too.
INCLUDE_TEMP = False
idx = collections.defaultdict(dict)
for pkg, entries in T.items():
    for c, e in entries.items():
        if INCLUDE_TEMP or c.startswith("CVE-"):
            idx[c][pkg] = e

def pkgs(c): return set(idx.get(c, {}))
def is_kernel(c):
    ps = pkgs(c)
    return bool(ps) and all(p.startswith("linux") for p in ps)
def unscored(x):
    return x["base_score"] == 5.0 and x["impact_subscore"] == 5.0 and x["exploitability_subscore"] == 1.9

def status(c):
    ents = [e["releases"]["bookworm"] for e in idx.get(c, {}).values() if "bookworm" in e.get("releases", {})]
    if not ents: return "no entry"
    if all(e["status"] == "resolved" for e in ents): return "fixed"
    opens = [e for e in ents if e["status"] != "resolved"]
    if all(e.get("urgency") == "unimportant" for e in opens): return "unimportant"
    if any("nodsa" in e for e in opens): return "no DSA"
    return "other"

R = {}
# kernel share, all Debian images
R["kernel_split"] = {f"{p}-{v}": dict(unique=len(S[f"{p}-{v}"]), kernel=sum(map(is_kernel, S[f"{p}-{v}"])))
                     for p in PY for v in DEB}
# bookworm status by kernel/other (Python 3.12) and fixed share for all bookworm images
R["status_312"] = {}
for img in ["3.12-bookworm", "3.12-slim-bookworm"]:
    m = collections.Counter()
    for c in S[img]:
        m[f"{'kernel' if is_kernel(c) else 'other'}|{status(c)}"] += 1
    R["status_312"][img] = dict(sorted(m.items()))
R["fixed_share_bookworm"] = {f"{p}-{v}": sum(status(c) == "fixed" for c in S[f"{p}-{v}"]) / len(S[f"{p}-{v}"])
                             for p in PY for v in ["bookworm", "slim-bookworm"]}
# source packages (Table IV)
R["source_packages_312"] = {}
for v in DEB:
    img = f"3.12-{v}"; pc = collections.Counter()
    for c in S[img]:
        for p in pkgs(c): pc[p] += 1
    R["source_packages_312"][img] = dict(distinct=len(pc), unmapped=sum(not pkgs(c) for c in S[img]),
                                         top=pc.most_common(15))
# CVE age (year in the identifier; TEMP excluded), Fig. age
BUCKETS = ["<=2015", "2016-19", "2020-22", "2023", "2024", "2025"]
def bucket(y):
    return "<=2015" if y <= 2015 else "2016-19" if y <= 2019 else "2020-22" if y <= 2022 else str(y)
R["age_share_312"] = {}
for v in DEB:
    ys = [int(c.split("-")[1]) for c in S[f"3.12-{v}"] if c.startswith("CVE-")]
    cnt = collections.Counter(bucket(y) for y in ys)
    R["age_share_312"][f"3.12-{v}"] = {b: round(100 * cnt[b] / len(ys), 1) for b in BUCKETS}
    R["age_share_312"][f"3.12-{v}"]["median_year"] = statistics.median(ys)
# how kernel CVEs look through CVSS and EPSS
R["kernel_signals_312"] = {}
for v in ["bookworm", "bullseye"]:
    img = f"3.12-{v}"; K = [c for c in S[img] if is_kernel(c)]; O = [c for c in S[img] if not is_kernel(c)]
    ge7 = lambda c: not unscored(info[c]) and info[c]["base_score"] >= 7
    R["kernel_signals_312"][img] = dict(
        cvss_ge7_kernel=sum(map(ge7, K)), cvss_ge7_all=sum(map(ge7, S[img])),
        epss_ge001_kernel=sum(epss_t0.get(c, 0) >= 0.01 for c in K),
        epss_ge001_all=sum(epss_t0.get(c, 0) >= 0.01 for c in S[img]),
        median_epss_kernel=statistics.median(epss_t0.get(c, 0) for c in K),
        median_epss_other=statistics.median(epss_t0.get(c, 0) for c in O))
(HERE / "results").mkdir(exist_ok=True)
json.dump(R, open(HERE / "results/tracker_results.json", "w"), indent=1)
print(json.dumps({k: R[k] for k in ["status_312", "kernel_signals_312"]}, indent=1))
print({i: R["kernel_split"][i] for i in R["kernel_split"] if i.startswith("3.12")})
print(R["age_share_312"])
