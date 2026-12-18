"""Fetch compressed sizes per architecture of the official python tags from Docker Hub.

Writes data/hub_sizes.json. Note: tags are rebuilt regularly, so sizes reflect the day of the query.
"""
import json, urllib.request
from pathlib import Path

PY = ["3.9", "3.10", "3.11", "3.12", "3.13", "3.14-rc"]
VAR = ["alpine3.21", "alpine3.22", "slim-bookworm", "slim-bullseye", "bookworm", "bullseye"]
out = {}
for p in PY:
    for v in VAR:
        tag = f"{p}-{v}"
        try:
            d = json.load(urllib.request.urlopen(
                f"https://hub.docker.com/v2/repositories/library/python/tags/{tag}", timeout=15))
            sz = {i["architecture"] + (i.get("variant") or ""): i["size"]
                  for i in d.get("images", []) if i.get("architecture") != "unknown"}
            out[tag] = {"last_updated": d.get("last_updated"), "amd64": sz.get("amd64"),
                        "arm64": sz.get("arm64v8") or sz.get("arm64"), "armv7": sz.get("armv7"),
                        "archs": sorted(sz)}
        except Exception as e:  # tag may have been removed (e.g., 3.14-rc after the final release)
            out[tag] = {"err": str(e)[:80]}
json.dump(out, open(Path(__file__).resolve().parent.parent / "data/hub_sizes.json", "w"), indent=1)
