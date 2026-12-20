# December 2026 Python container reconstruction: data access

This guide describes the reports-only distribution of `python-containers-december-2026-reconstruction`, version **1.0.0**. The repository contains the verifier and collection source. Obtain the archive and its external SHA-256 file from the advisor handoff location. The local handoff receipt identifies the exact archive, checksum, and tested Git commit.

## What is included

- **36** authoritative configurations on `linux/amd64`, each with its original native Trivy `0.77.0` report, Grype `0.124.0` report, and Syft `1.58.0` JSON inventory: **108** reports in all. Report bytes and paths relative to the catalog root are unchanged.
- The original `collection-catalog.json` and `collection-audit.md`, `package.json`, this guide (`DATA_ACCESS.md` in the archive), and `SHA256SUMS`.
- Run plans, database identity records and fingerprints, selected Dockerfile and base-image provenance, image and report validation records, and the recorded APT validation plans, summaries, and retry policy and inputs.

The canonical catalog also describes the full experimental record. Archive, database-content, command-log, and other full-evidence paths in it can be absent by design. This distribution excludes image archives, scanner binaries, databases, caches, and pilot or incomplete reports. The separate verified full backup supports audit and restoration; its `RESTORE.md` describes that workflow. Do not use the full-backup verifier or collector `status` on this reports-only package.

The July 2025 Trivy dataset in `analyzed/` and the existing analytical inputs are separate historical records. The December reconstruction uses December scanner database snapshots and, for Bullseye, the explicit archive transformation. Historical label `3.14-rc` corresponds to built Python **3.14.0b4**. Keep both labels in subsequent work.

## Verify from any Linux directory

Use Python 3.11 or later, GNU tar with Zstandard support, and `sha256sum`. Docker, Trivy, Grype, Syft, credentials, network access, and database refreshes are not needed to verify or load the reports. Set these paths to the local files:

```sh
REPO=/path/to/checked-out-repository
DOWNLOAD=/path/to/download-directory
EXTRACTION=/path/to/new-empty-extraction-directory
ARCHIVE=python-containers-december-2026-reconstruction-1.0.0.tar.zst
DATASET="$EXTRACTION/python-containers-december-2026-reconstruction-1.0.0"

(cd "$DOWNLOAD" && sha256sum --check --strict "$ARCHIVE.sha256") &&
mkdir -p -- "$EXTRACTION" &&
tar --zstd -xf "$DOWNLOAD/$ARCHIVE" -C "$EXTRACTION" &&
python3 -B "$REPO/tools/verify_reports.py" "$DATASET"
```

Continue only after the verifier reports `PASS`. It checks the exact package inventory and SHA-256 manifest, the canonical catalog, and all 108 reports' structure and image identity. The report-path fields that point to the original collection host are evidence; leave them unchanged. The verifier compares these strings to the recorded input identity and opens reports at the relative paths in the catalog.

## Load a report without running an analysis

Use the catalog row as the source of truth. This example only loads one native report and prints the catalog key and image identity:

```sh
python3 -B - "$DATASET" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
catalog = json.loads((root / "collection-catalog.json").read_bytes())
row = next(item for item in catalog["configurations"]
           if (item["python_label"], item["os_variant"], item["platform"])
           == ("3.9", "bookworm", "linux/amd64"))
report = json.loads((root / row["artifacts"]["trivy"]["path"]).read_bytes())
print(row["python_label"], row["os_variant"], report["Metadata"]["ImageID"])
PY
```

Select `grype` or `syft` to load those native report formats. The 3.9 Bookworm row uses the verified completed chain from the interrupted Debian run. The 23 other planned configurations from that run and the pilot and APT-only builds do not contribute primary reports.

## Code and dataset provenance

The canonical catalog SHA-256 is `fe5838e3f193b531066143c14b9c5b97db8017fb2cf174a04865b0b4315656cf`. Its per-run `collector_sha256` maps distinguish two exact source groups:

| Collector source | Authoritative runs that used its bytes |
|---|---|
| `4dc1479556ebb5ec560905e992c2a1fa9e793fa8` | `20261218T222041Z.1dvtqt7s`, `20261219T021149Z.z1omjnob` |
| `5fb40818cd95164edb48c9cf5cbc84b9145f611b` | `20261219T035425Z.hgy5f9wq`, `20261219T110321Z.epudp6rj`, `20261219T134116Z.yur5spzy` |

The run records say `4dc1479` for all five runs because it was the Git `HEAD` at collection time. For the last three, the run fingerprints match the then-uncommitted collector bytes preserved in `5fb4081`. The package descriptor names the separate handoff tooling commit; it does not replace the recorded collection revision. The audit documents incomplete future rebuild reproducibility and the original Alpine provenance gap. Verification establishes artifact integrity and identity, not vulnerability detection coverage.

The local package is intended for controlled advisor access. Original reports and provenance retain historical absolute paths and identifiers. Review access and redistribution terms before any public release.
