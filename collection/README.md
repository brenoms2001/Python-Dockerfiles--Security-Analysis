# Historical Python image collection

This collector builds the Dockerfiles in `downloaded/` and preserves raw vulnerability and package inventory data. It follows the pilot `20261218T200032Z.6TVL2Ral` and runs separately from both analytical implementations.

## Requirements

- Linux with Python 3.11 or newer and Git. The collector uses only the Python standard library; run it from the repository root.
- A local Linux Docker Engine with the **containerd image store**, a local Unix-socket context, and that context's running, single-node Buildx `docker` driver supporting `linux/amd64`. The Docker client and server APIs must both be at least 1.48. The pilot used Docker Engine 29.10.1. Select the context with `docker context use` or `DOCKER_CONTEXT`. Unset `DOCKER_HOST`, `DOCKER_API_VERSION`, `BUILDKIT_HOST`, and `BUILDX_CONFIG`; the collector pins the checked context and its built-in builder.
- The collector requires Trivy **0.77.0**, Grype **0.124.0**, and Syft **1.58.0**. Put them on an absolute directory in `PATH`. Preflight records the tool binaries, Buildx plugin, Docker daemon and builder, and fingerprints of the Docker client configuration and network settings. Docker CLI configuration and proxy values are not copied into the metadata. Use the same configuration when resuming.
- Network access for Docker base images, build dependencies, and registry provenance. Database initialization also needs access to the Trivy and Grype database repositories. Reusing a snapshot avoids database downloads.
- An external Linux filesystem with enough space for archives, logs, saved database files, working copies, scanner scratch, failed attempts, and the free-space reserve (`--reserve-gib`, 2 GiB by default). The pilot databases alone need about 11.7 GiB for the saved and working copies. Fresh initialization checks for 12 GiB of additional free space before downloading. The collector checks both Docker's reported data root and `/var/lib/containerd`; use `--containerd-root DIRECTORY` if the daemon stores containerd data elsewhere. These checks are estimates and do not guarantee space for all build layers or detect every quota.

## Discover and preview

```bash
python3 -B -m collection list
python3 -B -m collection list --python-version 3.12 --os-variant slim-bookworm

EXPERIMENTS="$HOME/workspace/research/python-containers-experiments"
PILOT="$EXPERIMENTS/20261218T200032Z.6TVL2Ral"
python3 -B -m collection run --os-family alpine \
  --output-dir "$EXPERIMENTS" --reuse-db "$PILOT" --dry-run
```

The Alpine selection contains 12 configurations: six Python versions (`3.9` through `3.13`, plus `3.14-rc`) crossed with `alpine3.21` and `alpine3.22`. Filters accept exact names, can repeat, and combine as OR within each filter and AND across filters. `--os-family debian` includes the full and slim Debian variants. With no filters, all 36 Dockerfiles are selected. Dry run reads the catalog and computes input checksums in memory; it creates no directory and runs no external commands. It does not check tool availability, database age, or disk space.

## Start an authorized run

To launch the Alpine experiment with the pilot snapshot:

```bash
EXPERIMENTS="$HOME/workspace/research/python-containers-experiments"
PILOT="$EXPERIMENTS/20261218T200032Z.6TVL2Ral"
python3 -B -m collection run --os-family alpine \
  --output-dir "$EXPERIMENTS" --reuse-db "$PILOT"
```

Alternatively, explicitly request a new snapshot:

```bash
python3 -B -m collection run --os-family alpine \
  --output-dir "$EXPERIMENTS" --init-db
```

The CLI prints the new run directory before collection starts. It preserves all selected Dockerfiles first, prepares one snapshot, then builds and scans one image at a time. It uses the pilot's `--pull --no-cache` build and records Buildx metadata, the Docker identity, and available base provenance. Base tags, package repositories, and other external build dependencies can change or become unavailable: this protocol records what a run resolved and does not guarantee bit-for-bit rebuilds of the pilot.

Builds have a four-hour deadline by default (`--build-timeout-hours`). Other subprocesses have a 30-minute deadline (`--command-timeout-minutes`); Trivy also has its own 15-minute limit. Configure deadlines at launch; a resume uses the original values.

### Bullseye security archive

On Debian 11 Bullseye, the retired security mirror can still advertise packages whose files are only available in the Debian archive. For an explicitly authorized **new** Bullseye-only run, use `--os-variant bullseye --os-variant slim-bullseye --bullseye-security-archive`. The option rejects mixed selections, including `--os-family debian` on its own. The context preserves `Dockerfile.original`, the build input `Dockerfile`, `Dockerfile.diff`, and both Dockerfile hashes and the policy version in `input.json`. The historical files and older run plans remain usable as evidence; a run in progress still requires its original collector fingerprint.

The policy pins the original official base tags to verified registry index digests and records the separate `linux/amd64` platform manifest and configuration digests. It changes only the active `bullseye-security` entry from `http://deb.debian.org/debian-security` to `http://archive.debian.org/debian-security`. Main and updates keep their original URLs. HTTP preserves the inherited transport while the Slim base bootstraps CA certificates. APT signature, package integrity, and Release validity checks keep their defaults. Each update starts with an empty list directory, treats any retrieval error as fatal, and logs the two regular `InRelease` hashes and a successful checksum check for the expected signed security `InRelease` before using the package indexes. The pinned security release is dated September 12, 2026 and has no `Valid-Until` field. A changed release stops the build for review. The original Dockerfile cleanup still removes indexes, and the verification writes no files into the resulting image.

#### Isolated APT validation before collection

After approval, run the following from the repository root. The preparation subcommand creates two checksummed contexts and does not invoke Docker. The builds use the corresponding historical Python 3.9 dependency blocks, including both Slim transactions, and download and verify the two BlueZ packages that returned 404 in the failed build. They export only APT evidence into a fresh sibling directory for each variant. No CPython compilation, scanner, or database operation is involved.

```bash
(
  set -eu
  EXPERIMENTS="$HOME/workspace/research/python-containers-experiments"
  VALIDATION="$(python3 -B -m collection prepare-bullseye-apt-validation --output-dir "$EXPERIMENTS")"
  echo "Validation directory: $VALIDATION"
  (cd "$VALIDATION" && sha256sum --check --strict INPUT-SHA256SUMS)
  BUILDER="$(docker context show)"
  for variant in bullseye slim-bullseye; do
    BUILDX_METADATA_PROVENANCE=max docker buildx build --builder "$BUILDER" \
      --platform linux/amd64 --pull --no-cache --progress=plain --target evidence \
      --metadata-file "$VALIDATION/$variant.buildx.json" \
      --output "type=local,dest=$VALIDATION/$variant.evidence" \
      --file "$VALIDATION/$variant/Dockerfile.apt-validation" "$VALIDATION/$variant" \
      >"$VALIDATION/$variant.build.log" 2>&1
  done
  (cd "$VALIDATION" && find . -type f ! -path './SHA256SUMS' -exec sha256sum {} + > SHA256SUMS)
)
```

Review both build logs and the exported `InRelease` files before authorizing collection. A repository retrieval, signature, validity, digest, or package error is a validation failure. For the interrupted December 19 Debian run, retain its completed 3.9 Bookworm image and failed Bullseye attempt. Start separate runs for the 12 Bullseye configurations, the five remaining full Bookworm configurations (explicitly select `3.10` through `3.14-rc`), and the six Slim Bookworm configurations. Use the original pilot snapshot and the 120-hour limit for all three.

### Database policy

- `--init-db` resolves the Trivy database OCI tag to a digest and downloads that digest. An explicit `grype db update` populates an empty cache during setup. Scan commands do not request any database updates; Trivy also skips the Java database and uses offline scan mode.
- `--reuse-db` accepts the pilot directory or a collector run directory containing a completed database stage. The collector verifies the source checksums, copies the vulnerability database files, records their provenance and hashes, and uses separate working caches for scans. The pilot's scan cache is not imported.
- Scanner processes use private home and configuration paths and a controlled environment. Trivy uses its own empty module directory, with no host YAML configuration or ignore file. Grype and Syft use the recorded run-owned configuration files. Scanner downloads do not inherit private registry credentials or proxy settings; use `--reuse-db` on hosts where isolated downloads cannot reach the public database sources.
- Grype's native hash and age validation remain enabled. The collector records and enforces the configured age for both databases: Trivy uses `UpdatedAt` and Grype uses `built`. The default is **120 hours**. The collector displays both UTC deadlines and the earliest one during preparation and resume. For the pilot snapshot the first deadline is **2026-12-23 06:20:06 UTC** (Grype). After preparing and verifying the working cache, the collector checks freshness at both ends of process creation and rejects attempts whose launch crosses the deadline. Both launch timestamps are recorded in the command journal. If the study protocol permits an older snapshot, choose and document an explicit `--db-max-age-hours HOURS` when starting a new run. An existing run keeps its original age policy.
- The snapshot records Trivy's schema and timestamps, available OCI descriptor and layer digests, Grype's native database status, source/archive checksum and local import digest, and SHA-256 hashes of the preserved files. Native scanner outputs remain unchanged.

## Run directory and verification

```text
<output-dir>/<UTC-timestamp>.<unique-suffix>/
├── run.json
├── environment/attempt-000001/       # Git, host, Docker, Buildx, scanner versions
├── database/attempt-000001/          # Native metadata, config, databases/, database.json
├── images/<python-version>/<os-variant>/
│   ├── context/attempt-000001/      # Dockerfile and input.json
│   ├── build/attempt-000001/        # Build logs, inspection, Buildx and base evidence
│   ├── export/attempt-000001/       # image.tar, archive.json, raw archive metadata
│   ├── trivy/attempt-000001/        # trivy.json and validation.json
│   ├── grype/attempt-000001/        # grype.json and validation.json
│   ├── syft/attempt-000001/         # syft.json and validation.json
│   └── validate/attempt-000001/     # image.json links the archive and native reports
├── resume-checks/                   # Environment evidence when resuming commands
└── SHA256SUMS                       # Published after all stages finish successfully
```

Each attempt has a `started.json` record, a `result.json` if it reached a terminal state, and a `SHA256SUMS` if it succeeded. Each command records its argument vector, environment overrides, deadline, UTC timestamps, elapsed time, exit code and output paths in `commands.jsonl`; stdout and stderr are saved separately. The collector requires the pilot's single-image OCI-bearing Docker archive and verifies the configuration digest, OCI manifest digest, stored layer hashes, and uncompressed layer hashes. The archive SHA-256 is checked before and after each scan; each report must identify the archive path and the image configuration digest. Available base layers are compared with the exported configuration; unavailable optional registry evidence is recorded.

`status` and `resume` verify the final manifest and every planned stage before reporting a run as complete. To verify just the final file checksums, run `sha256sum --check --strict SHA256SUMS` from the run directory. The final manifest includes retained failed attempts and excludes the run lock and working caches. Schema checks focus on report structure and identity; they do not measure scanner completeness or vulnerability correctness.

## Resume an interrupted or failed run

Use the exact directory printed by `run`:

```bash
RUN="$EXPERIMENTS/<printed-run-id>"
python3 -B -m collection status "$RUN"
python3 -B -m collection resume "$RUN"
# Authorize another attempt at a failed or interrupted stage:
python3 -B -m collection resume "$RUN" --retry-failed
```

The collector stops at the first error and preserves partial stage files and logs. On SIGINT or SIGTERM it terminates the active local command's process group and reaps the subprocess. This does not guarantee cancellation of work already delegated to Docker or BuildKit. It rejects writable paths containing symbolic links, and a run lock prevents a second collector from writing to the same run. Keep the run on the original local filesystem and do not rearrange it while a collection is active. A retry uses a new attempt directory; resume reports and retains any working directories left behind by abrupt termination. Only the current session's temporary working directory is removed on ordinary exit.

A damaged completed artifact stops resume; restore its exact bytes from a verified copy or start a new run. Keep the original run path, collector source, tools, and Docker configuration. Before exporting a completed build, the collector verifies the saved tag still points to the recorded image. If it is missing or has changed, restore that exact tagged image or start a new run. The collector never substitutes a new build for a completed one. A failed fresh database initialization can repeat its explicit downloads only when retried. No automatic Docker image deletion or pruning occurs.

## Tests

```bash
python3 -B -m unittest discover -s collection/tests -v
```

Tests use temporary files, mocked Docker and scanner processes, and harmless Python subprocesses for interruption and deadline checks. They do not build images, scan images, or download databases.
