"""Pilot-compatible argument vectors and isolated scanner configuration."""

PLATFORM = "linux/amd64"
TRIVY_DB_REPOSITORY = "ghcr.io/aquasecurity/trivy-db"
TRIVY_ENV = {"TRIVY_SKIP_VERSION_CHECK": "true", "TRIVY_DISABLE_TELEMETRY": "true"}
PILOT_SCANNERS = {"trivy": "0.77.0", "grype": "0.124.0", "syft": "1.58.0"}
TOOL_COMMANDS = {
    "docker-version": (["docker", "version", "--format", "{{json .}}"], {}),
    "buildx-version": (["docker", "buildx", "version"], {}),
    "trivy-version": (["trivy", "--config", "", "--version"], TRIVY_ENV),
    "grype-version": (["grype", "version"], {"GRYPE_CHECK_FOR_APP_UPDATE": "false"}),
    "syft-version": (["syft", "version"], {"SYFT_CHECK_FOR_APP_UPDATE": "false"}),
}


def build(context, folder, tag, builder):
    return [
        "docker", "buildx", "build", "--builder", builder, "--platform", PLATFORM, "--pull", "--no-cache",
        "--load", "--provenance=false", "--progress=plain",
        "--metadata-file", str(folder / "buildx-build.json"),
        "--iidfile", str(folder / "buildx.iid"), "--tag", tag,
        "--file", str(context / "Dockerfile"), str(context),
    ]


def export(tag):
    return ["docker", "save", "--platform", PLATFORM, tag]


def trivy_image(cache, modules):
    return ["trivy", "image", "--config", "", "--cache-dir", str(cache),
            "--module-dir", str(modules),
            "--no-progress", "--skip-version-check", "--disable-telemetry", "--timeout", "15m"]


def trivy_download(cache, digest, modules):
    return trivy_image(cache, modules) + [
        "--db-repository", f"{TRIVY_DB_REPOSITORY}@{digest}", "--download-db-only", "--debug",
    ]


def grype_config(max_age_hours):
    return (
        "check-for-app-update: false\n"
        "db:\n"
        "  auto-update: false\n"
        "  validate-by-hash-on-start: true\n"
        "  validate-age: true\n"
        f"  max-allowed-built-age: {max_age_hours}h\n"
    )


def grype(configs):
    return ["grype", "--config", str(configs / "grype-config.yaml")]


def scan(tool, archive, cache, configs, *, modules=None):
    if tool == "trivy":
        return trivy_image(cache, modules) + [
            "--input", str(archive), "--scanners", "vuln", "--format", "json", "--list-all-pkgs",
            "--ignorefile", "", "--skip-db-update", "--skip-java-db-update",
            "--offline-scan", "--parallel", "2",
        ]
    source = f"docker-archive:{archive}"
    if tool == "grype":
        return grype(configs) + [source, "--output", "json"]
    return ["syft", "--config", str(configs / "syft-config.yaml"), "scan", source,
            "--output", "syft-json", "--parallelism", "2"]
