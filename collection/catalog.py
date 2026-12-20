"""Discover and select historical inputs without consulting analysis artifacts."""

import re
from dataclasses import dataclass
from pathlib import Path

from .core import require, sha256

REPOSITORY = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:-(rc)(\d*)?)?")
VARIANT = re.compile(r"[a-z0-9][a-z0-9.-]*")


@dataclass(frozen=True)
class Configuration:
    version: str
    variant: str
    family: str
    dockerfile: Path

    def record(self, repository):
        return {"python_version": self.version, "os_variant": self.variant, "os_family": self.family,
                "dockerfile": self.dockerfile.relative_to(repository).as_posix(),
                "dockerfile_sha256": sha256(self.dockerfile)}


def version_key(version):
    major, minor, patch, release_candidate, candidate_number = VERSION.fullmatch(version).groups()
    return int(major), int(minor), int(patch or 0), not release_candidate, int(candidate_number or 0)


def discover(repository=REPOSITORY):
    configurations = []
    for dockerfile in (repository / "downloaded").glob("*/*/Dockerfile"):
        version, variant = dockerfile.parts[-3:-1]
        if not VERSION.fullmatch(version) or not VARIANT.fullmatch(variant):
            continue
        require(dockerfile.is_file() and dockerfile.resolve() == dockerfile,
                f"Historical Dockerfile must be a regular file without symbolic links: {dockerfile}")
        family = "alpine" if variant.startswith("alpine") else "debian" if variant in {
            "bookworm", "bullseye", "slim-bookworm", "slim-bullseye",
        } else "other"
        configurations.append(Configuration(version, variant, family, dockerfile))
    return sorted(configurations, key=lambda item: (version_key(item.version), item.variant))


def select(configurations, versions=(), variants=(), families=()):
    for values, attribute in ((versions, "version"), (variants, "variant"), (families, "family")):
        unknown = set(values) - {getattr(item, attribute) for item in configurations}
        require(not unknown, f"Unknown {attribute}: {', '.join(sorted(unknown))}")
    return [item for item in configurations
            if (not versions or item.version in versions)
            and (not variants or item.variant in variants)
            and (not families or item.family in families)]
