"""Preflight and execution settings for the pilot's local Docker workflow."""

import hashlib
import json
import os
import platform
import re
import shutil
from pathlib import Path
from tempfile import mkdtemp

from . import commands
from .catalog import REPOSITORY
from .core import NETWORK_ENV, Runner, check_space, open_directory, read_json, require, sha256, write_json

UNSUPPORTED_OVERRIDES = ("DOCKER_HOST", "DOCKER_API_VERSION", "BUILDKIT_HOST", "BUILDX_CONFIG")
LOCAL_ENDPOINT = '{{if eq (index (split .Endpoints.docker.Host ":") 0) "unix"}}' \
                 '{{json .Endpoints.docker.Host}}{{else}}null{{end}}'


def execution_settings(runner):
    for key in UNSUPPORTED_OVERRIDES:
        require(not os.environ.get(key), f"Unset {key}; select the pilot-compatible local Docker context instead")
    docker_env = runner.command_environment("docker", {})
    executables = {}
    for tool in ("git", "docker", *commands.PILOT_SCANNERS):
        located = shutil.which(tool, path=docker_env["PATH"])
        require(located, f"Required executable not found: {tool}")
        binary = Path(located).resolve()
        executables[tool] = {"path": str(binary), "sha256": sha256(binary)}

    config = Path(docker_env.get("DOCKER_CONFIG") or Path.home() / ".docker")
    require(config.is_absolute(), "DOCKER_CONFIG must be an absolute directory")
    config = config / "config.json"
    fingerprints = {key: hashlib.sha256(docker_env[key].encode()).hexdigest()
                    for key in NETWORK_ENV if key in docker_env}
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        if docker_env.get(key):
            require(Path(docker_env[key]).is_absolute(), f"{key} must be an absolute path")
    if docker_env.get("SSL_CERT_FILE"):
        fingerprints["certificate_file"] = sha256(Path(docker_env["SSL_CERT_FILE"]).resolve())
    return {"executables": executables, "docker_config": str(config),
            "docker_config_sha256": sha256(config.resolve()) if config.exists() else None,
            "network_env_sha256": fingerprints, "command_path": docker_env["PATH"],
            "host": platform.platform(), "machine": platform.machine(), "python": platform.python_version()}


def verify_versions(folder):
    versions = {}
    for tool, expected in commands.PILOT_SCANNERS.items():
        output = (folder / f"{tool}-version.out").read_text(encoding="utf-8")
        match = re.search(r"(?m)^Version:\s*(\S+)", output)
        version = match[1] if match else None
        require(version == expected, f"Expected {tool} {expected}, found {version or 'unknown'}")
        versions[tool] = version
    docker = read_json(folder / "docker-version.out")
    for role in ("Client", "Server"):
        value = docker[role]["ApiVersion"]
        require(isinstance(value, str) and re.fullmatch(r"\d+\.\d+", value)
                and tuple(map(int, value.split("."))) >= (1, 48),
                f"Docker {role.lower()} API {value} is incompatible; docker save requires API 1.48 or newer")
    require(docker["Server"]["Os"] == "linux", "The Docker daemon must run Linux")
    return versions


def capture_environment(folder, runner, containerd_root):
    settings = execution_settings(runner)
    runner.execution = settings
    context = runner.run("docker-context-show", ["docker", "context", "show"]).read_text().strip()
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", context), "Invalid Docker context name")
    selected = os.environ.get("BUILDX_BUILDER")
    require(not selected or selected == context, "Use the Docker context's built-in Buildx builder")
    settings["context"] = context
    endpoint = runner.run("docker-context", ["docker", "context", "inspect", "--format", LOCAL_ENDPOINT],
                          stdout=folder / "docker-host.json")
    host = read_json(endpoint)
    require(isinstance(host, str) and host.startswith("unix:///"), "Use a local Unix-socket Docker context")
    settings["endpoint"] = host

    for name, (argv, env) in commands.TOOL_COMMANDS.items():
        if name == "trivy-version":
            env = dict(env, TRIVY_CACHE_DIR=str(folder / "version-cache"))
        path = runner.run(name, argv, env=env, stdout=folder / f"{name}.out")
        require(path.stat().st_size > 0, f"Missing version output: {path}")
    settings["scanner_versions"] = verify_versions(folder)

    builder = runner.run("builder-inspect", ["docker", "buildx", "inspect", context]).read_text()
    # Last Activity changes when builds run. Keep the rest, including worker labels and GC configuration.
    builder_lines = [line.strip() for line in builder.splitlines() if not line.startswith("Last Activity:")]
    fields = {}
    for line in builder_lines:
        key, separator, value = line.partition(":")
        if separator:
            fields.setdefault(key, []).append(value.strip())
    require(fields.get("Driver") == ["docker"] and fields.get("Endpoint") == [context]
            and fields.get("Status") == ["running"] and len(fields.get("BuildKit version", [])) == 1
            and len(fields.get("Platforms", [])) == 1
            and commands.PLATFORM in {p.strip().rstrip("*") for p in fields["Platforms"][0].split(",")},
            f"Expected a running, single-node Docker driver builder for {commands.PLATFORM}; see {folder}")
    settings["builder"] = context
    settings["builder_details"] = builder_lines

    info = runner.run("docker-storage", [
        "docker", "info", "--format",
        "{{json .DockerRootDir}}\n{{json .DriverStatus}}\n{{json .ID}}\n"
        '{{range .ClientInfo.Plugins}}{{if eq .Name "buildx"}}{{json .Path}}{{end}}{{end}}',
    ])
    root, drivers, daemon_id, plugin = map(json.loads, info.read_text().splitlines())
    require(root and Path(root).is_absolute() and daemon_id
            and ["driver-type", "io.containerd.snapshotter.v1"] in (drivers or []),
            "The pilot workflow requires Docker's containerd image store")
    settings.update(docker_root=root, containerd_root=containerd_root, daemon_id=daemon_id, storage=drivers)
    require(plugin and Path(plugin).is_absolute(), "Cannot identify the Docker Buildx plugin")
    settings["buildx_plugin"] = {"path": plugin, "sha256": sha256(Path(plugin).resolve())}
    git = ["git", "--no-optional-locks", "-C", str(REPOSITORY)]
    runner.run("git-commit", git + ["rev-parse", "HEAD"])
    runner.run("git-status", git + ["status", "--porcelain=v1", "--untracked-files=all"])
    write_json(folder / "execution.json", settings)


def recheck_environment(root, prior, lock_fd, timeouts, containerd_root):
    checks = root / "resume-checks"
    with open_directory(checks, create=True) as directory_fd:
        name = Path(mkdtemp(prefix="check-", dir=f"/proc/self/fd/{directory_fd}")).name
    folder = checks / name
    capture_environment(folder, Runner(folder, lock_fd, timeouts), containerd_root)
    before = read_json(prior / "execution.json")
    after = read_json(folder / "execution.json")
    changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    changed += [f"{name}.out" for name in commands.TOOL_COMMANDS
                if sha256(prior / f"{name}.out") != sha256(folder / f"{name}.out")]
    require(not changed, f"Experiment environment changed ({', '.join(changed)}); see {folder}. "
                         "Restore it or start a new run.")


def check_docker_space(settings, reserve):
    for key in ("docker_root", "containerd_root"):
        path = Path(settings[key])
        require(path.is_dir(), f"Cannot check Docker storage at {path} ({key}); verify the host storage path")
        check_space(path, reserve)
