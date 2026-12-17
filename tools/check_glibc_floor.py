"""Reject preview binaries requiring a newer glibc than the DEB declares."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

NEEDED = re.compile(r"^\s*0x[0-9a-f]+:\s+Name:\s+(GLIBC_[^\s]+)\s", re.MULTILINE)
NUMERIC = re.compile(r"[0-9]+(?:\.[0-9]+)+\Z")


def numeric_version(text):
    if not NUMERIC.fullmatch(text):
        raise ValueError(f"unrecognized glibc version: {text}")
    return tuple(map(int, text.split(".")))


def needed_glibc(text):
    """Match version needs, not symbol definitions or the version symbol index."""
    sections = text.split("\nVersion needs section ", 1)
    if len(sections) != 2:
        raise ValueError("ELF has no version needs section")
    tags = set(NEEDED.findall(sections[1]))
    if not tags:
        raise ValueError("ELF has no glibc version requirements")
    return tags


def check(text, floor):
    violations = []
    for tag in sorted(needed_glibc(text)):
        raw = tag.removeprefix("GLIBC_")
        if not NUMERIC.fullmatch(raw) or numeric_version(raw) > floor:
            violations.append(tag)
    return violations


def read_elf(path):
    completed = subprocess.run(
        ["readelf", "--wide", "--version-info", str(path.resolve(strict=True))],
        env=dict(os.environ, LC_ALL="C"),
        check=True, capture_output=True, text=True,
    )
    return completed.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--floor", required=True, type=numeric_version)
    parser.add_argument("artifacts", nargs="+", type=Path)
    args = parser.parse_args()
    ok = True
    for path in args.artifacts:
        try:
            violations = check(read_elf(path), args.floor)
            if violations:
                print(f"{path.name}: above declared glibc floor or unrecognized: {', '.join(violations)}",
                      file=sys.stderr)
                ok = False
        except (ValueError, OSError, subprocess.CalledProcessError) as error:
            print(f"{path.name}: cannot validate glibc requirements: {error}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
