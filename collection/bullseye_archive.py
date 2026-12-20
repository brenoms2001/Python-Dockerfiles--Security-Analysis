"""Versioned build-context policy for the archived Debian Bullseye security suite."""

import difflib
import re
import shlex

from .core import require

BASES = {
    "bullseye": {
        "original_reference": "buildpack-deps:bullseye",
        "registry_index_digest": "sha256:30d62be8c0d1960899261429cd3960bccffbd075f324adae967c79f410bde24f",
        "platform_manifest_digest": "sha256:861d612f2bccf851b081e8c4db098d305c804c909230258a78feb41b9f0e7eb1",
        "image_config_digest": "sha256:bed366a801c77497cca4d5adab7b47e5a84f03e576c8d29f44b6eb6b3b0b95c3",
    },
    "slim-bullseye": {
        "original_reference": "debian:bullseye-slim",
        "registry_index_digest": "sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd",
        "platform_manifest_digest": "sha256:70509c95d1857a3704c0a5d92ee2e0adac95f612a9386889d70760bfd7c1ebba",
        "image_config_digest": "sha256:d38033c65c2a9d9b288116787724b5bae6667f79d6e2592154042ba312759ff8",
    },
}
NAME = "bullseye-security-archive-v1"
UPDATES = {"bullseye": 1, "slim-bullseye": 2}
OLD_URL = "http://deb.debian.org/debian-security"
ARCHIVE_URL = "http://archive.debian.org/debian-security"
OLD_ENTRY = f"deb {OLD_URL} bullseye-security main"
ARCHIVE_ENTRY = f"deb {ARCHIVE_URL} bullseye-security main"
SOURCE_ENTRIES = (
    "deb http://deb.debian.org/debian bullseye main",
    OLD_ENTRY,
    "deb http://deb.debian.org/debian bullseye-updates main",
)
LIST_DIRECTORY = "/var/lib/apt/lists"
MAIN_RELEASES = (
    f"{LIST_DIRECTORY}/deb.debian.org_debian_dists_bullseye_InRelease",
    f"{LIST_DIRECTORY}/deb.debian.org_debian_dists_bullseye-updates_InRelease",
)
SECURITY_RELEASE = f"{LIST_DIRECTORY}/archive.debian.org_debian-security_dists_bullseye-security_InRelease"
SECURITY_SHA256 = "405ed3dd62cd1fb797b1f5340ccef3f14b32352e564ba65b4d68c29933660ff4"


def policy_for(variants):
    require(set(variants) <= BASES.keys(),
            "--bullseye-security-archive requires only bullseye or slim-bullseye variants")
    return {
        "name": NAME,
        "platform": "linux/amd64",
        "original_repository": OLD_URL,
        "archive_repository": ARCHIVE_URL,
        "security_inrelease": {
            "url": f"{ARCHIVE_URL}/dists/bullseye-security/InRelease",
            "sha256": SECURITY_SHA256,
            "date_utc": "2026-09-12T09:27:08Z",
            "valid_until": None,
        },
        "base_images": {variant: BASES[variant] for variant in sorted(set(variants))},
    }


def pinned_reference(base):
    return f"docker.io/library/{base['original_reference']}@{base['registry_index_digest']}"


def run_lines(commands):
    return "RUN set -eux; \\\n\t" + "; \\\n\t".join(commands) + "\n"


def rewrite_sources():
    sources = "/etc/apt/sources.list"
    entries = " ".join(shlex.quote(entry) for entry in SOURCE_ENTRIES)
    expression = shlex.quote(f"s|^{OLD_ENTRY.replace('.', '[.]')}$|{ARCHIVE_ENTRY}|")
    active = f"sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' {sources}"
    expected = f"printf '%s\\n' {entries}"
    return run_lines((
        f'test "$({active})" = "$({expected})"',
        "for source in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; "
        'do test ! -e "$source"; done',
        f"sed -i {expression} {sources}",
        f"grep -Fx {shlex.quote(ARCHIVE_ENTRY)} {sources}",
    ))


def apt_update():
    """Discard stale lists, require every index, and verify the authenticated security release."""
    return (
        f"rm -rf {LIST_DIRECTORY}/*",
        "apt-get -o APT::Update::Error-Mode=any update",
        "sha256sum " + " ".join(MAIN_RELEASES),
        rf"printf '%s  %s\n' {SECURITY_SHA256} {SECURITY_RELEASE} | sha256sum --check --strict",
    )


def derive(original, variant):
    base = BASES[variant]
    lines = original.decode("utf-8").splitlines(keepends=True)
    from_lines = [line for line in lines if re.match(r"^\s*FROM\b", line, re.IGNORECASE)]
    expected_from = f"FROM {base['original_reference']}\n"
    require(from_lines == [expected_from], f"Unexpected historical FROM instruction for {variant}")
    update_lines = [line for line in lines if re.search(r"\bapt-get\b.*\bupdate\b", line)]
    expected_update = "\tapt-get update; \\\n"
    require(update_lines == [expected_update] * UPDATES[variant],
            f"Unexpected historical APT update instructions for {variant}")
    replacement = "".join(f"\t{command}; \\\n" for command in apt_update())
    return "".join(
        f"FROM {pinned_reference(base)}\n\n{rewrite_sources()}" if line == expected_from
        else replacement if line == expected_update else line
        for line in lines
    ).encode("utf-8")


def diff(original, derived):
    return "".join(difflib.unified_diff(
        original.decode("utf-8").splitlines(keepends=True),
        derived.decode("utf-8").splitlines(keepends=True),
        fromfile="Dockerfile.original", tofile="Dockerfile",
    )).encode("utf-8")


def verified_update_lines(log, variant):
    """Retain the successful checksum records emitted by the actual BuildKit RUN instructions."""
    check = re.escape(f"{SECURITY_RELEASE}: OK")
    lines = re.findall(rf"^#\d+[ \t]+\d+(?:\.\d+)?[ \t]+{check}$", log, re.MULTILINE)
    require(len(lines) == UPDATES[variant],
            f"Build log must show {UPDATES[variant]} successful security InRelease checks for {variant}")
    return lines


def validation_dockerfile(original, variant):
    """Prepare an isolated APT-only replay of the reviewed Python 3.9 transactions."""
    install_blocks = re.findall(
        r"^\tapt-get install -y --no-install-recommends \\\n((?:\t\t[a-z0-9.+-]+ \\\n)+)\t; \\\n",
        original.decode("utf-8"), re.MULTILINE,
    )
    require(len(install_blocks) == UPDATES[variant], f"Unexpected validation package blocks for {variant}")
    dockerfile = f"FROM {pinned_reference(BASES[variant])} AS apt-check\n\n{rewrite_sources()}\n"
    for number, block in enumerate(install_blocks, start=1):
        packages = " ".join(re.findall(r"^\t\t([a-z0-9.+-]+) ", block, re.MULTILINE))
        evidence = f"/apt-validation/update-{number}"
        install = "apt-get install" if number < len(install_blocks) else "apt-get -s install"
        dockerfile += run_lines((
            *apt_update(),
            f"mkdir -p {evidence}",
            f"cp /etc/apt/sources.list {' '.join((*MAIN_RELEASES, SECURITY_RELEASE))} {evidence}/",
            f"{install} -y --no-install-recommends {packages}",
        ))
    dockerfile += run_lines((
        "apt-cache policy libbluetooth3 libbluetooth-dev",
        'packages="$(mktemp -d)"',
        'chmod 0755 "$packages"',
        'chown _apt "$packages"',
        'cd "$packages"',
        "apt-get download libbluetooth3=5.55-3.1+deb11u2 libbluetooth-dev=5.55-3.1+deb11u2",
        r"printf '%s  %s\n'"
        " 10b650a0307d9788a09ba0bf287dfa171ed405e8ef48746a14113b3b60b785c0"
        " 'libbluetooth3_5.55-3.1+deb11u2_amd64.deb'"
        " 76ba2636c6648c14ffaaef6a2e379c93c8016f241bb099debf89250e4b3bd6c1"
        " 'libbluetooth-dev_5.55-3.1+deb11u2_amd64.deb' | sha256sum --check --strict",
        'cd /',
        f'rm -rf "$packages" {LIST_DIRECTORY}/*',
    ))
    return dockerfile + "\nFROM scratch AS evidence\nCOPY --from=apt-check /apt-validation/ /\n"
