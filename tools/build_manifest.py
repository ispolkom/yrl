#!/usr/bin/env python3
"""Bind a BUILD-001 capabilities statement to an exact preview artifact.

The probe must execute the artifact's linked Rust core. This file is not a
signature, trust root, or runtime-policy report.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

ROLES = {"client", "server", "relay", "audit", "release-tool", "update-tool", "windows-client", "android-client", "handshake-probe"}
NAMED_ROLES = {"yrl": "client", "yrld": "server", "yrl-relay": "relay", "yrl-audit": "audit", "yrl-release": "release-tool", "yrl-update": "update-tool", "yrl_windows.dll": "windows-client", "libyrl_mobile.so": "android-client", "wire_compat_probe": "handshake-probe"}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def core(probe):
    data = subprocess.check_output([str(probe), "build-capabilities"], timeout=20)
    value = json.loads(data)
    loaded_hash = value.pop("loaded_artifact_sha256", None)
    if value.get("schema_version") != 1 or value.get("effective_policy") is not None:
        raise ValueError("unsupported or falsely effective core capabilities")
    return value, loaded_hash


def bound_core(artifact, probe):
    if artifact.name == "yrl_windows.dll":
        if probe.name != "Yrl.Client.exe" or probe.parent != artifact.parent:
            raise ValueError("Windows probe must be the adjacent packaged client")
    elif artifact != probe:
        raise ValueError("executable probe must be the exact artifact")
    value, loaded_hash = core(probe)
    if artifact.name == "yrl_windows.dll":
        if loaded_hash != sha256(artifact):
            raise ValueError("loaded Windows DLL hash differs from artifact")
    return value


def checkout_matches(value):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    clean = not subprocess.check_output(["git", "--no-optional-locks", "status", "--porcelain"], cwd=ROOT, text=True).strip()
    if value.get("git_commit") != commit or value.get("source_tree_clean") != clean:
        raise ValueError("linked Rust build provenance differs from current checkout")


def expected(value, features):
    actual = sorted(value["compiled"]["cargo_features"])
    declared = sorted(filter(None, features.split(",")))
    if actual != declared:
        raise ValueError(f"feature mismatch: compiled={actual}, declared={declared}")
    wire = "negotiated-v1" if "crypto-profiles" in actual else "legacy-v1"
    if value["compiled"]["wire_format"] != wire:
        raise ValueError("wire description conflicts with compiled feature closure")
    profiles = {"0x00010001"}
    if "pq-hybrid" in actual:
        profiles.add("0x00020001")
    if "hybrid-signatures" in actual:
        profiles.add("0x00030001")
    if set(value["compiled"]["crypto_profiles"]) != profiles:
        raise ValueError("profile description conflicts with compiled feature closure")


def create(args):
    artifact = pathlib.Path(args.artifact).resolve(strict=True)
    probe = pathlib.Path(args.probe).resolve(strict=True)
    value = bound_core(artifact, probe)
    checkout_matches(value)
    if value.get("component_role") != args.role:
        raise ValueError("component role differs from linked Rust core")
    if artifact.name in NAMED_ROLES and args.role != NAMED_ROLES[artifact.name]:
        raise ValueError("component role conflicts with artifact name")
    expected(value, args.expected_features)
    value["artifact"] = {"name": artifact.name, "sha256": sha256(artifact)}
    value["build_class"] = "preview"
    output = pathlib.Path(args.output)
    if output.exists():
        raise ValueError("refusing to overwrite an existing manifest")
    output.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    print(f"{value['artifact']['sha256']}  {artifact.name}")


def verify(args):
    artifact = pathlib.Path(args.artifact).resolve(strict=True)
    probe = pathlib.Path(args.probe).resolve(strict=True)
    value = json.loads(pathlib.Path(args.manifest).read_text())
    if value.get("component_role") not in ROLES or value.get("build_class") != "preview":
        raise ValueError("invalid component role or build class")
    if artifact.name in NAMED_ROLES and value["component_role"] != NAMED_ROLES[artifact.name]:
        raise ValueError("component role conflicts with artifact name")
    if value.get("artifact") != {"name": artifact.name, "sha256": sha256(artifact)}:
        raise ValueError("artifact hash or name mismatch")
    embedded = bound_core(artifact, probe)
    if {k: v for k, v in value.items() if k not in ("artifact", "build_class")} != embedded:
        raise ValueError("manifest differs from linked Rust core")
    expected(embedded, args.expected_features)
    print(f"PASS {artifact.name} {value['artifact']['sha256']}")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for action in ("create", "verify"):
        p = sub.add_parser(action)
        p.add_argument("--artifact", required=True)
        p.add_argument("--probe", required=True)
        p.add_argument("--expected-features", default="")
        if action == "create":
            p.add_argument("--role", required=True, choices=sorted(ROLES))
            p.add_argument("--output", required=True)
        else:
            p.add_argument("--manifest", required=True)
    args = parser.parse_args()
    try:
        {"create": create, "verify": verify}[args.command](args)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
