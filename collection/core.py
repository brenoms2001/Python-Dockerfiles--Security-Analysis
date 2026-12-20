"""Filesystem integrity, process execution, and stage records."""

import errno
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .commands import PILOT_SCANNERS


class CollectionError(Exception):
    """An experiment cannot safely continue."""


DISK_ERRORS = {errno.ENOSPC, errno.EDQUOT}
STATUS_RESERVE = ".status-reserve"
NETWORK_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy",
               "no_proxy", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")
DOCKER_ENV = ("HOME", "DOCKER_CONFIG", "DOCKER_CONTEXT", "BUILDX_BUILDER", *NETWORK_ENV)
SCANNER_OVERRIDES = {
    "trivy": {"TMPDIR", "TRIVY_CACHE_DIR", "TRIVY_SKIP_VERSION_CHECK", "TRIVY_DISABLE_TELEMETRY"},
    "grype": {"TMPDIR", "GRYPE_DB_CACHE_DIR", "GRYPE_CHECK_FOR_APP_UPDATE"},
    "syft": {"TMPDIR", "SYFT_CHECK_FOR_APP_UPDATE"},
}


def utc_now():
    return datetime.now(timezone.utc)


def timestamp():
    return utc_now().isoformat()


def require(condition, message):
    if not condition:
        raise CollectionError(message)


def read_json(path):
    try:
        return json.loads(path.read_bytes())
    except (ValueError, UnicodeError) as exc:
        raise CollectionError(f"Invalid JSON in {path}: {exc}") from exc


def write_json(path, value):
    # Publish status only after its complete contents are on disk.
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def sha256(path):
    require(path.is_file() and not path.is_symlink(), f"Expected a regular file: {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def directory_path(path):
    """Normalize a writable directory path without following symbolic links."""
    path = path.expanduser().absolute()
    current = Path(path.anchor)
    for part in path.parts[1:]:
        if part == "..":
            current = current.parent
            continue
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            continue
        require(stat.S_ISDIR(mode), f"Expected a directory without symbolic links: {current}")
    return current


@contextmanager
def open_directory(path, *, create=False):
    """Open each component relative to its checked parent, without following links."""
    path = directory_path(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            if create:
                try:
                    os.mkdir(part, dir_fd=fd)
                except FileExistsError:
                    pass
            child_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        yield fd
    finally:
        os.close(fd)


def files_under(root, skip_directories=()):
    def fail(error):
        raise error

    for directory, directories, files in os.walk(root, onerror=fail):
        for name in directories + files:
            path = Path(directory, name)
            mode = path.lstat().st_mode
            require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), f"Unexpected file type: {path}")
        if Path(directory) == root:
            directories[:] = [name for name in directories if name not in skip_directories]
        yield from (Path(directory, name).relative_to(root).as_posix() for name in files)


def safe_relative(name):
    path = PurePosixPath(name)
    require(
        name == path.as_posix() and not path.is_absolute() and path.parts
        and ".." not in path.parts and not any(char in name for char in "\\\n\r"),
        f"Unsafe manifest path: {name!r}",
    )
    return path


def manifest_entries(path):
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        if name.startswith("./"):  # GNU sha256sum manifests from the pilot
            name = name[2:]
        safe_relative(name)
        require(
            separator and re.fullmatch(r"[0-9a-f]{64}", digest) and name not in entries,
            f"Invalid checksum record in {path}: {line!r}",
        )
        entries[name] = digest
    require(entries, f"Empty manifest: {path}")
    return entries


def verify_files(root, entries):
    for name, expected in entries.items():
        path = root
        for part in safe_relative(name).parts:
            path = path / part
            require(not path.is_symlink(), f"Unexpected symbolic link: {path}")
        require(sha256(path) == expected, f"SHA-256 mismatch: {path}")


def write_manifest(root, destination, names):
    entries = {name: sha256(root / safe_relative(name)) for name in sorted(names)}
    require(entries, f"No files to record in {destination}")
    with destination.open("x", encoding="utf-8") as stream:
        for name, digest in entries.items():
            stream.write(f"{digest}  {name}\n")
        stream.flush()
        os.fsync(stream.fileno())
    return entries


def check_space(path, required):
    free = shutil.disk_usage(path).free
    require(free >= required, f"Insufficient disk space at {path}: {free:,} bytes free; "
                              f"at least {required:,} bytes required")


def error_text(exc):
    if isinstance(exc, OSError) and exc.errno in DISK_ERRORS:
        return f"Disk space or quota exhausted: {exc}"
    return str(exc) or type(exc).__name__


class CommandError(CollectionError):
    def __init__(self, argv, code, stderr, *, timeout=None):
        self.exit_code = code
        with stderr.open("rb") as stream:
            stream.seek(max(0, stderr.stat().st_size - 4096))
            tail = stream.read().decode("utf-8", errors="replace").strip()
        outcome = f"timed out after {timeout:g} seconds" if timeout else f"exited with code {code}"
        super().__init__(f"{argv[0]} {outcome}; see {stderr}"
                         + (f"\n{tail}" if tail else ""))


class Runner:
    def __init__(self, folder, lock_fd, timeouts=None, execution=None):
        self.folder = folder
        self.lock_fd = lock_fd
        self.timeouts = timeouts or {"build": 4 * 3600, "command": 30 * 60}
        self.execution = execution or {}

    def log(self, entry):
        with (self.folder / "commands.jsonl").open("ab", buffering=0) as stream:
            original_size = stream.tell()
            line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
            for retry in (False, True):
                try:
                    if stream.write(line) != len(line):
                        raise OSError(errno.ENOSPC, "Incomplete command journal write")
                    os.fsync(stream.fileno())
                    return
                except OSError as exc:
                    reserve = self.folder / STATUS_RESERVE
                    if retry or exc.errno not in DISK_ERRORS or not reserve.exists():
                        raise
                    reserve.unlink()
                    stream.truncate(original_size)

    def command_environment(self, tool, env):
        # Use only absolute PATH entries because commands run from changing attempt directories.
        path = os.pathsep.join(part for part in os.get_exec_path() if os.path.isabs(part))
        environment = {"PATH": path, "LANG": "C.UTF-8", "TZ": "UTC"}
        if tool == "docker":
            environment.update({key: os.environ[key] for key in DOCKER_ENV if key in os.environ})
            if "docker_config" in self.execution:
                config = Path(self.execution["docker_config"])
                fingerprint = sha256(config.resolve()) if config.exists() else None
                require(fingerprint == self.execution["docker_config_sha256"],
                        "Docker client configuration changed after preflight")
                environment["DOCKER_CONFIG"] = str(config.parent)
        if tool in PILOT_SCANNERS:
            require(env.keys() <= SCANNER_OVERRIDES[tool], f"Unsupported scanner environment override for {tool}")
            private = self.folder / "scanner" / tool
            for key, name in (("HOME", "home"), ("XDG_CONFIG_HOME", "config"),
                              ("XDG_CACHE_HOME", "cache"), ("XDG_DATA_HOME", "data"),
                              ("XDG_STATE_HOME", "state")):
                directory = private / name
                directory_path(directory)
                directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                environment[key] = str(directory)
        environment.update(env)
        return environment

    def run(self, name, argv, *, stdout=None, env=None, cwd=None, check_launch=None):
        stdout = stdout or self.folder / f"{name}.stdout.log"
        stderr = self.folder / f"{name}.stderr.log"
        cwd = cwd or self.folder
        env = env or {}
        tool = argv[0]
        environment = self.command_environment(tool, env)
        argv = [self.execution.get("executables", {}).get(tool, {}).get("path", tool), *argv[1:]]
        if tool == "docker" and self.execution.get("context"):
            argv[1:1] = ["--context", self.execution["context"]]
        modules = None
        if argv[1:2] == ["image"] and tool == "trivy":
            modules = self.folder / "trivy-modules"
            require("--module-dir" in argv and argv[argv.index("--module-dir") + 1] == str(modules)
                    and "--config" in argv and argv[argv.index("--config") + 1] == "",
                    "Trivy must use its own empty module directory and no external configuration")
            require(not modules.is_symlink() and modules.is_dir() and not any(modules.iterdir()),
                    f"Trivy module directory is not empty: {modules}")
        evidence_env = environment if tool in PILOT_SCANNERS else env
        timeout = self.timeouts["build" if name == "build" else "command"]
        record = {"command": name, "argv": argv, "cwd": str(cwd), "environment": evidence_env,
                  "timeout_seconds": timeout,
                  "stdout": str(stdout), "stderr": str(stderr)}
        start = time.monotonic()
        result = {"exit_code": None}
        process = None
        interrupted = None
        waiting = False

        def handle_interrupt(signum, _frame):
            nonlocal interrupted, waiting
            if interrupted is None:
                interrupted = signum
            if waiting:
                waiting = False
                raise KeyboardInterrupt

        # Latch signals through Popen and cleanup. Only the wait may raise from the handler.
        with ExitStack() as handlers:
            for signum in (signal.SIGINT, signal.SIGTERM):
                handlers.callback(signal.signal, signum, signal.getsignal(signum))
                signal.signal(signum, handle_interrupt)
            try:
                self.log(dict(record, event="started", time_utc=timestamp()))
                with stdout.open("xb") as output, stderr.open("xb") as errors:
                    launch = utc_now()
                    if check_launch is not None:
                        check_launch(launch)
                    if interrupted is not None:
                        raise KeyboardInterrupt
                    result["launch_utc"] = launch.isoformat()
                    process = subprocess.Popen(
                        argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=errors, start_new_session=True,
                        pass_fds=(self.lock_fd,),
                    )
                    confirmed = utc_now()
                    result["launch_confirmed_utc"] = confirmed.isoformat()
                    # Conservatively require the entire process creation window to be valid.
                    if check_launch is not None:
                        check_launch(confirmed)
                    try:
                        waiting = True
                        if interrupted is not None:
                            raise KeyboardInterrupt
                        result["exit_code"] = process.wait(timeout=timeout)
                    finally:
                        waiting = False
                if interrupted is not None:
                    raise KeyboardInterrupt
            except BaseException as exc:
                if process is not None and result["exit_code"] is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    result["exit_code"] = process.wait()
                if interrupted is not None and not isinstance(exc, KeyboardInterrupt):
                    result["error"] = "KeyboardInterrupt"
                    raise KeyboardInterrupt from exc
                if isinstance(exc, subprocess.TimeoutExpired):
                    error = CommandError(argv, result["exit_code"], stderr, timeout=timeout)
                    result["error"] = error_text(error)
                    raise error from exc
                result["error"] = error_text(exc)
                raise
            finally:
                if interrupted is not None:
                    result["interrupt_signal"] = signal.Signals(interrupted).name
                try:
                    self.log(dict(record, **result, event="finished", time_utc=timestamp(),
                                  duration_ms=round((time.monotonic() - start) * 1000)))
                except OSError:
                    if not result["exit_code"] and "error" not in result:
                        raise
                    print(f"Could not write terminal command record: {name}, {result}", file=sys.stderr)
        if interrupted is not None:
            raise KeyboardInterrupt
        if result["exit_code"]:
            raise CommandError(argv, result["exit_code"], stderr)
        if modules is not None:
            require(not modules.is_symlink() and modules.is_dir() and not any(modules.iterdir()),
                    f"Trivy module directory changed: {modules}")
        return stdout


START = "started.json"
RESULT = "result.json"
SUMS = "SHA256SUMS"


def attempts(stage):
    require(not stage.is_symlink(), f"Unexpected symbolic link: {stage}")
    if not stage.exists():
        return []
    result = sorted(stage.iterdir())
    for number, path in enumerate(result, start=1):
        require(path.is_dir() and not path.is_symlink() and path.name == f"attempt-{number:06d}",
                f"Invalid stage attempt: {path}")
    return result


def attempt_result(folder):
    path = folder / RESULT
    if not path.exists():
        return {"status": "interrupted"}
    result = read_json(path)
    require(isinstance(result, dict) and result.get("status") in {"completed", "failed", "interrupted"},
            f"Invalid stage result: {path}")
    return result


def verify_attempt(folder, plan_digest):
    result = attempt_result(folder)
    require(result["status"] == "completed", f"Stage has no completed result: {folder}")
    require(result.get("plan_sha256") == plan_digest, f"Run plan changed: {folder}")
    require(sha256(folder / SUMS) == result.get("manifest_sha256"), f"Stage manifest changed: {folder}")
    entries = manifest_entries(folder / SUMS)
    require(set(entries) == set(files_under(folder)) - {SUMS, RESULT},
            f"Stage file inventory changed: {folder}")
    verify_files(folder, entries)
    return entries


class Stages:
    def __init__(self, root, lock_fd, retry, plan_digest, reserve, timeouts=None):
        self.root = root
        self.lock_fd = lock_fd
        self.retry = retry
        self.plan_digest = plan_digest
        self.reserve = reserve
        self.timeouts = timeouts
        self.execution = {}
        self.completed = {}

    def review(self, stages):
        """Verify existing results before starting any new work."""
        incomplete = None
        for stage in stages:
            history = attempts(self.root / stage)
            if history:
                require(incomplete is None, f"{stage} has attempts after an incomplete dependency: {incomplete}")
            for folder in history[:-1]:
                require(attempt_result(folder)["status"] != "completed",
                        f"An attempt exists after a completed stage: {folder}")
            if not history:
                if incomplete is None:
                    incomplete = stage
                continue
            folder = history[-1]
            if attempt_result(folder)["status"] == "completed":
                self.completed[stage] = (folder, verify_attempt(folder, self.plan_digest))
            else:
                require(self.retry, f"{stage} has a failed or interrupted attempt: {folder}. "
                                    "Resume explicitly with --retry-failed.")
                incomplete = stage

    def execute(self, stage, action):
        if stage in self.completed:
            return self.completed[stage][0]

        stage_path = self.root / stage
        check_space(self.root, self.reserve)
        with open_directory(stage_path, create=True) as stage_fd:
            check_space(stage_path, self.reserve)
            folder = stage_path / f"attempt-{len(attempts(stage_path)) + 1:06d}"
            os.mkdir(folder.name, dir_fd=stage_fd)
        print(f"Starting {stage} ({folder.name})", file=sys.stderr, flush=True)
        write_json(folder / START, {"stage": str(stage), "started_utc": timestamp()})
        reserve_file = folder / STATUS_RESERVE
        start = time.monotonic()
        result = {"plan_sha256": self.plan_digest}
        try:
            with reserve_file.open("xb") as stream:
                stream.write(bytes(64 * 1024))
                stream.flush()
                os.fsync(stream.fileno())
            action(folder, Runner(folder, self.lock_fd, self.timeouts, self.execution))
            reserve_file.unlink(missing_ok=True)
            entries = write_manifest(folder, folder / SUMS, list(files_under(folder)))
            result.update(status="completed", manifest_sha256=sha256(folder / SUMS))
        except KeyboardInterrupt:
            result.update(status="interrupted", error="Interrupted")
            raise
        except Exception as exc:
            result.update(status="failed", error=error_text(exc))
            if isinstance(exc, CommandError):
                result["exit_code"] = exc.exit_code
            raise CollectionError(f"{stage} failed ({folder}): {error_text(exc)}") from exc
        finally:
            reserve_file.unlink(missing_ok=True)
            if "status" in result:
                write_json(folder / RESULT, dict(result, finished_utc=timestamp(),
                                                 duration_ms=round((time.monotonic() - start) * 1000)))
        self.completed[stage] = (folder, entries)
        return folder
