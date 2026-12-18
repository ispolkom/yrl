#!/usr/bin/env python3
"""Offline inventory for the flat, framework-dependent Windows preview.

Check an already extracted, quiescent directory. Optionally copy the pinned
payload to a fresh lab directory and reverify it. No archive extraction,
application launch, installation or publisher authentication.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

MANIFEST = "SHA256SUMS"
MAX_FILES = 256
MAX_MANIFEST = 64 * 1024
REQUIRED = {
    "README.md", "Yrl.Client.exe", "Yrl.Client.dll", "Yrl.Client.deps.json",
    "Yrl.Client.runtimeconfig.json", "yrl_windows.dll", "build-capabilities.json",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
DOS_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.ASCII)


def reject_link(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"links and reparse points are not valid package entries: {path.name!r}")
    return info


def validate_name(name):
    if (not NAME.fullmatch(name) or name.endswith(".")
            or DOS_NAME.fullmatch(name.partition(".")[0].upper())
            or name.casefold() == MANIFEST.casefold()):
        raise ValueError(f"not a safe preview filename: {name!r}")


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inventory(root, has_manifest):
    if not stat.S_ISDIR(reject_link(root).st_mode):
        raise ValueError("preview root must be a directory")
    result, insensitive = {}, set()
    for entry in root.iterdir():
        name = entry.name
        if not stat.S_ISREG(reject_link(entry).st_mode):
            raise ValueError(f"expected only regular files in flat package: {name!r}")
        if name == MANIFEST:
            if not has_manifest:
                raise ValueError("refusing to overwrite an existing manifest")
            continue
        validate_name(name)
        folded = name.casefold()
        if folded in insensitive:
            raise ValueError(f"case-insensitive filename collision: {name!r}")
        insensitive.add(folded)
        result[name] = entry
        if len(result) > MAX_FILES:
            raise ValueError("too many payload files")
    if not REQUIRED.issubset(result):
        raise ValueError(f"missing required preview files: {', '.join(sorted(REQUIRED - result.keys()))}")
    return result


def create(root):
    files = inventory(root, has_manifest=False)
    data = "".join(f"{file_digest(files[name])}  {name}\n" for name in sorted(files)).encode("ascii")
    with (root / MANIFEST).open("xb") as out:
        out.write(data)
    return len(files), hashlib.sha256(data).hexdigest()


def parse(data):
    lines = data.decode("ascii").split("\n")
    if len(lines) < 2 or lines[-1] != "":
        raise ValueError("manifest must end with LF")
    result, insensitive = {}, set()
    for line in lines[:-1]:
        digest, delimiter, name = line.partition("  ")
        if delimiter != "  " or not DIGEST.fullmatch(digest):
            raise ValueError("malformed manifest record")
        validate_name(name)
        folded = name.casefold()
        if folded in insensitive:
            raise ValueError(f"duplicate manifest filename: {name!r}")
        insensitive.add(folded)
        result[name] = digest
        if len(result) > MAX_FILES:
            raise ValueError("too many manifest records")
    if list(result) != sorted(result):
        raise ValueError("manifest records are not in canonical filename order")
    return result


def verified_files(root, expected):
    if not DIGEST.fullmatch(expected):
        raise ValueError("supply the independently obtained lowercase manifest SHA-256")
    files = inventory(root, has_manifest=True)
    with (root / MANIFEST).open("rb") as stream:
        data = stream.read(MAX_MANIFEST + 1)
    if len(data) > MAX_MANIFEST:
        raise ValueError("manifest exceeds limit")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("manifest SHA-256 differs from expected")
    records = parse(data)
    if files.keys() != records.keys():
        raise ValueError("manifest and actual file sets do not match")
    for name in sorted(records):
        if file_digest(files[name]) != records[name]:
            raise ValueError(f"payload SHA-256 differs: {name!r}")
    return files


def verify(root, expected):
    return len(verified_files(root, expected))


def stage(root, parent, expected):
    files = verified_files(root, expected)
    if not stat.S_ISDIR(reject_link(parent).st_mode):
        raise ValueError("stage parent must be an existing directory")
    root, parent = root.resolve(strict=True), parent.resolve(strict=True)
    if parent == root or root in parent.parents:
        raise ValueError("stage parent must be outside the source package")
    # Unique directory, no reuse of an installation or a profile directory.
    destination = Path(tempfile.mkdtemp(prefix="yrl-preview-", dir=parent))
    try:
        # Keep a canonical manifest beside the exact verified file set, then
        # validate the copy rather than assuming a successful write is enough.
        for name in sorted((*files, MANIFEST)):
            with (root / name).open("rb") as source, (destination / name).open("xb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
        verify(destination, expected)
    except (OSError, ValueError):
        shutil.rmtree(destination)
        raise
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("create").add_argument("directory", type=Path)
    verifier = commands.add_parser("verify")
    verifier.add_argument("directory", type=Path)
    verifier.add_argument("--expected-manifest-sha256", required=True)
    staging = commands.add_parser("stage")
    staging.add_argument("directory", type=Path)
    staging.add_argument("parent", type=Path)
    staging.add_argument("--expected-manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action == "create":
            count, digest = create(args.directory)
            print(f"preview manifest: {count} payload files; sha256={digest}")
        elif args.action == "stage":
            path = stage(args.directory, args.parent, args.expected_manifest_sha256)
            print(f"preview copy verified; no launch: {path}")
        else:
            count = verify(args.directory, args.expected_manifest_sha256)
            print(f"preview inventory: {count} payload files verified (not publisher authentication)")
    except (OSError, ValueError) as err:
        print(f"preview inventory rejected: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
