"""Command-line interface for the historical image collector."""

import argparse
import json
import re
import signal
import sys
from pathlib import Path
from tempfile import mkdtemp

from . import bullseye_archive, commands, database
from .catalog import REPOSITORY, VARIANT, VERSION, discover, select
from .core import (CollectionError, directory_path, error_text, open_directory, read_json, require, timestamp,
                   utc_now, write_json)
from .pipeline import (IMAGE_STAGES, collector_hashes, describe_status, prepare_apt_validation, run_lock,
                       run_pipeline, status_lock)
from .validation import sha256_bytes

RUN_ID = re.compile(r"\d{8}T\d{6}Z\.[a-z0-9_]+")
PLAN_SCHEMA = 2


def add_filters(parser):
    parser.add_argument("--python-version", action="append", default=[], metavar="VERSION",
                        help="exact Python version; repeat to select multiple versions")
    parser.add_argument("--os-variant", action="append", default=[], metavar="VARIANT",
                        help="exact OS variant; repeat to select multiple variants")
    parser.add_argument("--os-family", action="append", default=[], choices=("alpine", "debian", "other"),
                        help="OS family; repeat to select multiple families")


def integer_in_range(minimum, maximum):
    def convert(text):
        try:
            value = int(text)
        except ValueError:
            value = None
        if value is None or not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"Expected an integer from {minimum} to {maximum}")
        return value
    return convert


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    subcommands = cli.add_subparsers(dest="command", required=True)
    listing = subcommands.add_parser("list", help="list available historical configurations")
    add_filters(listing)
    run = subcommands.add_parser("run", help="start a new run in an external directory")
    add_filters(run)
    run.add_argument("--output-dir", required=True, type=Path, metavar="DIRECTORY",
                     help="external parent directory for the new run")
    run.add_argument("--dry-run", action="store_true", help="print the plan without writing or running commands")
    run.add_argument("--bullseye-security-archive", action="store_true",
                     help="use the pinned Debian security archive for a Bullseye-only selection")
    snapshots = run.add_mutually_exclusive_group()
    snapshots.add_argument("--reuse-db", type=Path, metavar="RUN_DIRECTORY",
                           help="use a verified snapshot from the pilot or a previous collector run")
    snapshots.add_argument("--init-db", action="store_true", help="explicitly download a new database snapshot")
    run.add_argument("--db-max-age-hours", default=database.DEFAULT_MAX_AGE, type=integer_in_range(1, 876000),
                     help="maximum Trivy and Grype database age (default: 120 hours)")
    run.add_argument("--reserve-gib", default=2, type=integer_in_range(1, 1048576),
                     help="minimum free-space reserve in GiB (default: 2)")
    run.add_argument("--containerd-root", default=Path("/var/lib/containerd"), type=Path,
                     help="actual local containerd storage path (default: /var/lib/containerd)")
    run.add_argument("--build-timeout-hours", default=4, type=integer_in_range(1, 168),
                     help="deadline per CPython build (default: 4 hours)")
    run.add_argument("--command-timeout-minutes", default=30, type=integer_in_range(1, 1440),
                     help="deadline per other command (default: 30 minutes; Trivy also has its own 15-minute limit)")
    resume = subcommands.add_parser("resume", help="verify the run and continue its original plan")
    resume.add_argument("run_directory", type=Path)
    resume.add_argument("--retry-failed", action="store_true", help="allow new attempts after failures/interruption")
    status = subcommands.add_parser("status", help="show recorded run, image and stage states as JSON")
    status.add_argument("run_directory", type=Path)
    validation = subcommands.add_parser("prepare-bullseye-apt-validation",
                                        help="write two isolated APT-only build contexts without running Docker")
    validation.add_argument("--output-dir", required=True, type=Path, metavar="DIRECTORY",
                            help="external parent directory for the new validation inputs")
    return cli


def external_path(path):
    path = directory_path(path).resolve()
    require(not path.is_relative_to(REPOSITORY), f"Run output must be outside the repository: {path}")
    return path


def new_plan(options, configurations, output):
    source = options.reuse_db.expanduser().resolve() if options.reuse_db is not None else None
    if source is not None:
        require(source.is_dir(), f"Snapshot run directory does not exist: {source}")
        require(not output.is_relative_to(source), f"Run output cannot be inside its source snapshot: {source}")
    mode = "reuse" if source else "initialize" if options.init_db else "unspecified"
    require(options.dry_run or mode != "unspecified", "Select --reuse-db or explicitly authorize --init-db")
    plan = {
        "schema_version": PLAN_SCHEMA, "repository": str(REPOSITORY),
        "output_parent": str(output), "platform": commands.PLATFORM,
        "created_utc": timestamp(), "collector_sha256": collector_hashes(),
        "selection": {"python_versions": options.python_version, "os_variants": options.os_variant,
                      "os_families": options.os_family},
        "images": [item.record(REPOSITORY) for item in configurations],
        "reserve_bytes": options.reserve_gib * database.GIB,
        "containerd_root": str(options.containerd_root.expanduser().resolve()),
        "timeouts": {"build": options.build_timeout_hours * 3600, "command": options.command_timeout_minutes * 60},
        "database": {"mode": mode, "source": str(source) if source else None,
                     "max_age_hours": options.db_max_age_hours, "automatic_updates": False,
                     "grype_hash_validation": True, "java_database": False},
    }
    if options.bullseye_security_archive:
        plan["build_context_policy"] = bullseye_archive.policy_for([item.variant for item in configurations])
        for item, configuration in zip(plan["images"], configurations, strict=True):
            derived = bullseye_archive.derive(configuration.dockerfile.read_bytes(), configuration.variant)
            item["derived_dockerfile_sha256"] = sha256_bytes(derived).removeprefix("sha256:")
    return plan


def display_plan(plan):
    print(f"Dry run: {len(plan['images'])} configurations for {plan['platform']}, executed sequentially")
    print(f"Output parent: {plan['output_parent']}")
    database_plan = plan["database"]
    print(f"Database mode: {database_plan['mode']}; maximum age: {database_plan['max_age_hours']} hours")
    if database_plan["source"]:
        print(f"Snapshot source: {database_plan['source']}")
    if policy := plan.get("build_context_policy"):
        print(f"Build context policy: {policy['name']}; security repository: {policy['archive_repository']}")
    print("Per-image stages: " + " -> ".join(IMAGE_STAGES))
    for item in plan["images"]:
        print(f"{item['python_version']:8} {item['os_variant']:16} {item['os_family']:8} {item['dockerfile']}")


def load_plan(root):
    require(RUN_ID.fullmatch(root.name) and not (root / "run.json").is_symlink()
            and (root / "run.json").is_file(), f"Not a collector run directory: {root}")
    plan = read_json(root / "run.json")
    require(isinstance(plan, dict) and plan.get("schema_version") in (1, PLAN_SCHEMA)
             and plan.get("run_id") == root.name,
            f"Unsupported or invalid run plan: {root / 'run.json'}")
    require(root.parent == Path(plan["output_parent"]), f"Run directory was moved: {root}")
    seen = set()
    for item in plan["images"]:
        version, variant = item["python_version"], item["os_variant"]
        require(VERSION.fullmatch(version) and VARIANT.fullmatch(variant)
                and item["dockerfile"] == f"downloaded/{version}/{variant}/Dockerfile"
                and (version, variant) not in seen, f"Invalid historical configuration in run plan: {item}")
        seen.add((version, variant))
    require(seen, f"Run plan has no configurations: {root / 'run.json'}")
    if "build_context_policy" in plan:
        require(plan["build_context_policy"] == bullseye_archive.policy_for([variant for _, variant in seen]),
                f"Unsupported or altered build context policy: {root / 'run.json'}")
        require(all(re.fullmatch(r"[0-9a-f]{64}", item.get("derived_dockerfile_sha256", ""))
                    for item in plan["images"]), f"Missing derived Dockerfile checksums: {root / 'run.json'}")
    return plan


def main(argv=None):
    options = parser().parse_args(argv)
    try:
        if options.command == "prepare-bullseye-apt-validation":
            print(prepare_apt_validation(external_path(options.output_dir)))
            return 0
        if options.command in ("list", "run"):
            configurations = select(discover(), options.python_version, options.os_variant, options.os_family)
            require(configurations, "No historical configurations match the selection")
        if options.command == "list":
            print("Python version\tOS variant\tOS family\tDockerfile")
            for item in configurations:
                print(f"{item.version}\t{item.variant}\t{item.family}\t{item.dockerfile.relative_to(REPOSITORY)}")
            return 0
        if options.command == "run":
            output = external_path(options.output_dir)
            plan = new_plan(options, configurations, output)
            if options.dry_run:
                display_plan(plan)
                return 0
            with open_directory(output, create=True) as output_fd:
                name = Path(mkdtemp(prefix=utc_now().strftime("%Y%m%dT%H%M%SZ."),
                                    dir=f"/proc/self/fd/{output_fd}")).name
            root = output / name
            plan["run_id"] = root.name
            with run_lock(root) as lock_fd:
                write_json(root / "run.json", plan)
                print(f"Run directory: {root}", flush=True)
                run_pipeline(root, plan, lock_fd, False)
        else:
            root = external_path(options.run_directory)
            # Do not create a lock in an arbitrary external directory supplied by mistake.
            load_plan(root)
            if options.command == "status":
                with status_lock(root) as active:
                    print(json.dumps(describe_status(root, load_plan(root), active), indent=2))
                return 0
            with run_lock(root) as lock_fd:
                run_pipeline(root, load_plan(root), lock_fd, options.retry_failed, resuming=True)
        print(f"Run completed: {root}")
        return 0
    except KeyboardInterrupt:
        print("Collection interrupted. Use status to inspect the run before resuming.", file=sys.stderr)
        return 130
    except (CollectionError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Collection error: {error_text(exc)}", file=sys.stderr)
        return 1


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    sys.exit(main())
