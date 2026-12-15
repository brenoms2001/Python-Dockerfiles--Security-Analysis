"""Download weekly EPSS scores for every CVE in the scan results (FIRST EPSS API).

Usage: python3 fetch/fetch_epss.py [--start 2026-07-23] [--end 2026-12-13]
Writes data/epss_timeseries.json: {date: {cve: epss}}.
"""
import argparse, datetime, json, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
REPO = HERE.parent
ap = argparse.ArgumentParser()
ap.add_argument("--start", default="2026-07-23")
ap.add_argument("--end", default="2026-12-13")
a = ap.parse_args()

prof = json.load(open(REPO / "aggregated_summary/environmental_cve_profiles.json"))
cves = sorted({x["cve"] for rows in prof.values() for x in rows})
start, end = datetime.date.fromisoformat(a.start), datetime.date.fromisoformat(a.end)
dates, t = [], start
while t <= end:
    dates.append(t); t += datetime.timedelta(days=7)
if dates[-1] != end:
    dates.append(end)

out = {}
for d in dates:
    ds = d.isoformat(); out[ds] = {}
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        url = "https://api.first.org/data/v1/epss?limit=100&cve=" + ",".join(batch) + "&date=" + ds
        for attempt in range(4):
            try:
                r = json.load(urllib.request.urlopen(url, timeout=40)); break
            except Exception:
                time.sleep(3 * (attempt + 1))
        else:
            raise SystemExit(f"EPSS request failed for {ds}, batch {i}")
        for x in r["data"]:
            out[ds][x["cve"]] = float(x["epss"])
    print(ds, len(out[ds]), flush=True)
json.dump(out, open(HERE / "data/epss_timeseries.json", "w"))
