#!/usr/bin/env python3
"""Validate the exact six-binary Linux preview input before packaging."""
import json
import pathlib
import re
import sys

from build_manifest import NAMED_ROLES, sha256 as digest

NAMES = ("yrl", "yrld", "yrl-relay", "yrl-audit", "yrl-release", "yrl-update")
# Separate preview/probe builds are not standard server packages.
LAB_ONLY_FEATURES = frozenset({
    "lab-local-prepare", "lab-installed-audit", "managed-start-probe",
    "activation-bootstrap",
})
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
MAX_METADATA_BYTES = 256 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_metadata(path):
    require(path.is_file() and not path.is_symlink(), "invalid metadata file")
    with path.open("rb") as stream:
        data = stream.read(MAX_METADATA_BYTES + 1)
    require(len(data) <= MAX_METADATA_BYTES, "metadata exceeds size limit")
    return data.decode("utf-8")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate manifest field")
        result[key] = value
    return result


def read_manifest(path):
    entry = json.loads(read_metadata(path), object_pairs_hook=unique_object)
    require(isinstance(entry, dict), "manifest must be an object")
    require(entry.get("source_tree_clean") is True, "source_tree_clean must be true")
    require(isinstance(entry.get("compiled"), dict), "invalid compiled manifest")
    version = entry.get("yrl_version")
    require(isinstance(version, str) and 0 < len(version) <= 128 and
            version.isascii() and all(c.isalnum() or c in ".+-" for c in version),
            "invalid YRL version")
    return entry


def validate(release):
    release = pathlib.Path(release)
    artifacts = release / "artifacts"
    capabilities = release / "capabilities"
    require({p.name for p in artifacts.iterdir()} == set(NAMES), "incomplete or unexpected artifact set")
    require({p.name for p in capabilities.iterdir()} == {f"{n}.json" for n in NAMES}, "incomplete or unexpected manifest set")
    lines = read_metadata(release / "SHA256SUMS").splitlines()
    require(len(lines) == len(NAMES), "incomplete or duplicate checksum records")
    checksums = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9-]+)", line)
        require(match is not None, "invalid checksum record")
        sha, name = match.groups()
        require(name in NAMES and name not in checksums, f"unexpected or duplicate checksum entry: {name}")
        checksums[name] = sha
    require(set(checksums) == set(NAMES), "incomplete checksum set")
    entries = {}
    for name in NAMES:
        path = artifacts / name
        require(path.is_file() and not path.is_symlink(), f"invalid artifact: {name}")
        sha = digest(path)
        require(checksums[name] == sha, f"artifact checksum mismatch: {name}")
        entry = read_manifest(capabilities / f"{name}.json")
        require(entry.get("artifact") == {"name": name, "sha256": sha}, f"artifact identity mismatch: {name}")
        require(entry.get("component_role") == NAMED_ROLES[name], f"component role mismatch: {name}")
        require(entry.get("build_class") == "preview", f"build class mismatch: {name}")
        entries[name] = entry
    base = entries[NAMES[0]]
    for field in ("git_commit", "source_tree_clean", "yrl_version", "target", "target_os", "target_arch", "rustc", "cargo_lock_sha256", "compiled"):
        for name, entry in entries.items():
            require(entry.get(field) == base.get(field), f"mixed {field}: {name}")
    require(base.get("source_tree_clean") is True, "source tree was not clean")
    require(isinstance(base.get("git_commit"), str) and COMMIT.fullmatch(base["git_commit"]), "invalid git commit")
    require(isinstance(base.get("cargo_lock_sha256"), str) and HEX64.fullmatch(base["cargo_lock_sha256"]), "invalid Cargo.lock SHA-256")
    require(base.get("target") == "x86_64-unknown-linux-gnu", "wrong Linux target")
    require(base.get("target_os") == "linux" and base.get("target_arch") == "x86_64", "wrong target OS or architecture")
    require(isinstance(base.get("rustc"), str) and base["rustc"].startswith("rustc 1.96.0 "), "wrong Rust toolchain")
    features = base["compiled"].get("cargo_features")
    require(isinstance(features, list) and all(isinstance(f, str) for f in features), "invalid feature closure")
    require(len(features) == len(set(features)), "duplicate Cargo features")
    forbidden = LAB_ONLY_FEATURES.intersection(features)
    require(not forbidden, f"lab-only Cargo features in server package: {', '.join(sorted(forbidden))}")
    return base


def main():
    try:
        base = validate(sys.argv[1])
        print(base["git_commit"], base["yrl_version"], ",".join(base["compiled"]["cargo_features"]))
    except (IndexError, ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
