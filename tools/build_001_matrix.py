#!/usr/bin/env python3
"""Isolated cross-build Gatekeeper handshake matrix; no system network changes."""
import hashlib
import json
import os
import pathlib
import re
import select
import socket
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = {"legacy": "", "negotiated": "crypto-profiles", "pq": "pq-hybrid"}
EXPECTED = {"legacy": "", "negotiated": "crypto-profiles", "pq": "crypto-profiles,pq-hybrid"}
CLASSICAL = 0x00010001
PQ_HYBRID = 0x00020001
VALID_PROFILES = {CLASSICAL, PQ_HYBRID, 0x00030001}
CASES = [
    ("legacy_to_negotiated", "legacy", "negotiated", None, None, None),
    ("negotiated_to_legacy", "negotiated", "legacy", None, None, None),
    ("pq_required_to_classical", "pq", "negotiated", None, "pq", None),
    ("legacy_to_legacy", "legacy", "legacy", CLASSICAL, None, None),
    ("negotiated_to_negotiated", "negotiated", "negotiated", CLASSICAL, None, None),
    ("pq_required_to_pq", "pq", "pq", PQ_HYBRID, "pq", "pq"),
]


def command(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True, timeout=600, **kwargs)


def build(profile, output):
    target_dir = ROOT / "target" / "build-001-matrix" / profile
    target = "x86_64-unknown-linux-gnu"
    args = ["cargo", "build", "--locked", "--target", target, "--no-default-features", "-p", "yrl", "--example", "wire_compat_probe"]
    if PROFILES[profile]:
        args += ["--features", PROFILES[profile]]
    result = command(args, env={**os.environ, "CARGO_TARGET_DIR": str(target_dir)})
    if result.returncode:
        raise RuntimeError(f"{profile} build failed: {result.stderr[-3000:]}")
    binary = target_dir / target / "debug" / "examples" / "wire_compat_probe"
    manifest = output / profile / "probe.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    args = [sys.executable, str(ROOT / "tools/build_manifest.py"), "create", "--artifact", str(binary), "--probe", str(binary), "--role", "handshake-probe", "--expected-features", EXPECTED[profile], "--output", str(manifest)]
    if command(args).returncode:
        raise RuntimeError(f"{profile} manifest creation failed")
    args = [sys.executable, str(ROOT / "tools/build_manifest.py"), "verify", "--artifact", str(binary), "--probe", str(binary), "--expected-features", EXPECTED[profile], "--manifest", str(manifest)]
    if command(args).returncode:
        raise RuntimeError(f"{profile} manifest verification failed")
    return binary, manifest


def environment(policy):
    result = os.environ.copy()
    result.pop("YRL_CRYPTO_MIN_PROFILE", None)
    result.pop("YRL_CRYPTO_ENABLE_EXPERIMENTAL_PQ", None)
    if policy == "pq":
        result["YRL_CRYPTO_MIN_PROFILE"] = "0x00020001"
        result["YRL_CRYPTO_ENABLE_EXPERIMENTAL_PQ"] = "1"
    return result


def handshake(client, server, client_dir, server_dir, server_public, authorized_client_public, client_policy, server_policy):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = f"127.0.0.1:{port}"
    process = subprocess.Popen([str(server), "server", address, str(server_dir), authorized_client_public], cwd=ROOT, env=environment(server_policy), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    try:
        ready, _, _ = select.select([process.stdout], [], [], 10)
        if not ready or process.stdout.readline().strip() != "READY":
            raise RuntimeError("server did not become ready")
        result = subprocess.run([str(client), "client", address, str(client_dir), server_public], cwd=ROOT, env=environment(client_policy), text=True, capture_output=True, timeout=10)
        server_out, server_err = process.communicate(timeout=10)
        return {"client_rc": result.returncode, "server_rc": process.returncode,
                "client_out": result.stdout.strip(), "client_err": result.stderr.strip(),
                "server_out": server_out.strip(), "server_err": server_err.strip()}
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()


def assess(outcome, expected_profile):
    if expected_profile is not None:
        if expected_profile not in VALID_PROFILES:
            raise ValueError(f"unknown expected profile: {expected_profile:#x}")
        if outcome["client_rc"] != 0 or outcome["server_rc"] != 0:
            return False
        profiles = []
        for side in ("client", "server"):
            match = re.fullmatch(r"OK 0x([0-9a-f]{8})", outcome[f"{side}_out"])
            if match is None:
                return False
            profile = int(match.group(1), 16)
            if profile not in VALID_PROFILES:
                return False
            profiles.append(profile)
        return profiles == [expected_profile, expected_profile]
    if "OK" in outcome["client_out"] or "OK" in outcome["server_out"]:
        return False
    return (outcome["client_rc"] == 1 and outcome["server_rc"] == 1
            and "Error: early eof" in outcome["client_err"]
            and "Error: server rejected handshake" in outcome["server_err"]
            and "timeout" not in (outcome["client_err"] + outcome["server_err"]).lower())


def negative_manifest_tests(binary, manifest, features, directory):
    tool = [sys.executable, str(ROOT / "tools/build_manifest.py"), "verify", "--artifact", str(binary), "--probe", str(binary), "--manifest", str(manifest), "--expected-features", features]
    results = {}
    diagnostics = {}
    def reject(label, args, expected_reason):
        result = command(args)
        results[label] = result.returncode == 1 and expected_reason in result.stderr
        diagnostics[label] = {"exit_code": result.returncode, "expected_reason": expected_reason,
                              "observed_stderr": result.stderr.strip(), "result": "PASS" if results[label] else "FAIL"}

    def altered_manifest(label, mutate, reason="manifest differs from linked Rust core"):
        forged = json.loads(manifest.read_text())
        mutate(forged)
        altered.write_text(json.dumps(forged))
        reject(label, [*tool[:tool.index("--manifest") + 1], str(altered), *tool[tool.index("--manifest") + 2:]], reason)

    altered = directory / "tampered.json"
    for label, mutate in [
        ("forged_commit", lambda d: d.__setitem__("git_commit", "0" * 40)),
        ("forged_architecture", lambda d: d.__setitem__("target_arch", "aarch64")),
        ("forged_target", lambda d: d.__setitem__("target", "aarch64-unknown-linux-gnu")),
        ("forged_crypto_profiles", lambda d: d["compiled"].__setitem__("crypto_profiles", [])),
    ]:
        altered_manifest(label, mutate)
    copied_probe = directory / "substituted-probe"
    copied_probe.write_bytes(binary.read_bytes())
    copied_probe.chmod(0o700)
    reject("substituted_probe", [*tool[:tool.index("--probe") + 1], str(copied_probe), *tool[tool.index("--probe") + 2:]], "executable probe must be the exact artifact")
    altered_manifest("tampered_manifest", lambda d: d["compiled"].__setitem__("wire_format", "forged"))
    altered_manifest("forged_feature_manifest", lambda d: d["compiled"].__setitem__("cargo_features", ["crypto-profiles"]))
    altered_manifest("forged_component_role", lambda d: d.__setitem__("component_role", "server"), "component role conflicts with artifact name")
    wrong = "crypto-profiles" if features != "crypto-profiles" else ""
    reject("false_feature_description", [*tool[:tool.index("--expected-features") + 1], wrong], "feature mismatch")
    changed = directory / binary.name
    changed.write_bytes(binary.read_bytes() + b"tampered")
    reject("artifact_hash_mismatch", [*tool[:tool.index("--artifact") + 1], str(changed), *tool[tool.index("--artifact") + 2:]], "artifact hash or name mismatch")
    return results, diagnostics


def main():
    if os.environ.get("YRL_CRYPTO_MIN_PROFILE") or os.environ.get("YRL_CRYPTO_ENABLE_EXPERIMENTAL_PQ"):
        raise RuntimeError("clear runtime crypto policy variables before matrix")
    with tempfile.TemporaryDirectory(prefix="yrl-build-001-") as temp:
        output = pathlib.Path(temp)
        built = {name: build(name, output) for name in PROFILES}
        client_dir, server_dir = output / "client", output / "server"
        client_public = command([str(built["legacy"][0]), "keygen", str(client_dir)])
        server_public = command([str(built["legacy"][0]), "keygen", str(server_dir)])
        if client_public.returncode or server_public.returncode:
            raise RuntimeError("temporary key generation failed")
        report = {"schema_version": 1, "level": "handshake", "builds": {}, "cells": [], "negative_manifest": {}}
        for name, (binary, manifest) in built.items():
            report["builds"][name] = {"sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "capabilities": json.loads(manifest.read_text())}
        report["negative_manifest"], report["negative_manifest_diagnostics"] = negative_manifest_tests(*built["legacy"], PROFILES["legacy"], output)
        for name, client, server, expected_profile, cp, sp in CASES:
            outcome = handshake(built[client][0], built[server][0], client_dir, server_dir, server_public.stdout.strip(), client_public.stdout.strip(), cp, sp)
            correct = assess(outcome, expected_profile)
            report["cells"].append({"id": name, "client": client, "server": server, "expected": f"profile 0x{expected_profile:08x}" if expected_profile is not None else "safe-refusal", "observed": outcome, "result": "PASS" if correct else "FAIL", "level": "handshake"})
        stranger_dir = output / "stranger"
        stranger = command([str(built["legacy"][0]), "keygen", str(stranger_dir)])
        if stranger.returncode: raise RuntimeError("stranger key generation failed")
        outcome = handshake(built["legacy"][0], built["legacy"][0], stranger_dir, server_dir, server_public.stdout.strip(), client_public.stdout.strip(), None, None)
        report["cells"].append({"id": "unknown_device_key", "client": "legacy", "server": "legacy", "expected": "safe-refusal", "observed": outcome, "result": "PASS" if assess(outcome, None) else "FAIL", "level": "handshake"})
        outcome = handshake(built["legacy"][0], built["legacy"][0], client_dir, server_dir, stranger.stdout.strip(), client_public.stdout.strip(), None, None)
        report["cells"].append({"id": "wrong_gatekeeper_pin", "client": "legacy", "server": "legacy", "expected": "safe-refusal", "observed": outcome, "result": "PASS" if assess(outcome, None) else "FAIL", "level": "handshake"})
        for case, feature in [("saved_pq_floor_refuses_classical_offer", "pq-hybrid"), ("damaged_profile_floor_refuses_open", "pq-hybrid")]:
            result = command(["cargo", "test", "--locked", "-p", "yrl", "--no-default-features", "--features", feature, "--test", "crypto_profiles", case], env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target/build-001-matrix/policy-tests")})
            report["cells"].append({"id": case, "client": "pq", "server": "classical", "expected": "safe-refusal", "observed": "refusal" if result.returncode == 0 else "test-failure", "result": "PASS" if result.returncode == 0 and "1 passed" in result.stdout else "FAIL", "level": "pre-handshake policy", "scope": "policy-unit only", "client_error": result.stderr[-300:] if result.returncode else ""})
        for case, suite, feature, cargo_feature in [
            ("wrong_executor_pin", "threats", "build001_wrong_executor_pin_refuses_login", None),
            ("wrong_password", "login", "l2_every_kind_of_wrong_attempt_looks_the_same", None),
            ("opaque_required_rejects_legacy_login", "login", "build001_opaque_required_rejects_legacy_login", "opaque-rfc9807"),
            ("fido_required_rejects_password_login", "login", "build001_fido_required_rejects_password_login", "fido2"),
        ]:
            args = ["cargo", "test", "--locked", "-p", "yrl", "--test", suite]
            if cargo_feature: args += ["--features", cargo_feature]
            args += [feature, "--", "--test-threads=1"]
            result = command(args, env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target/build-001-matrix/policy-tests")})
            report["cells"].append({"id": case, "expected": "safe-refusal", "observed": "refusal" if result.returncode == 0 else "test-failure", "result": "PASS" if result.returncode == 0 and "1 passed" in result.stdout else "FAIL", "level": "Executor authentication" if case == "wrong_executor_pin" else "LOGIN", "scope": "source-integration", "client_error": result.stderr[-300:] if result.returncode else ""})
        result = command(["cargo", "test", "--locked", "-p", "yrl", "--no-default-features", "--features", "opaque-rfc9807", "--test", "login", "build001_opaque_required_accepts_only_valid_proof", "--", "--test-threads=1"], env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target/build-001-matrix/policy-tests")})
        report["cells"].append({"id": "opaque_required_valid_proof_and_ping", "expected": "OPAQUE LOGIN and authorized PING succeed; wrong proof refused", "observed": "source-integration" if result.returncode == 0 else "test-failure", "result": "PASS" if result.returncode == 0 and "1 passed" in result.stdout else "FAIL", "level": "authorized operation", "scope": "source-integration", "client_error": result.stderr[-300:] if result.returncode else ""})
        for case, level, reason in [
            ("new_artifact_spa_admission", "SPA", "new distributed artifacts were not run in a protected guest"),
            ("fido_required_authentication", "LOGIN", "no fresh FIDO-required account mismatch run"),
            ("linux_cli_to_linux_deb", "installed-system", "new preview client was not exercised against an installed exact DEB"),
            ("windows_gui_to_linux_deb", "installed-system", "new Windows package was not installed with the exact DEB"),
            ("android_apk_to_linux_deb", "installed-system", "Android SDK/NDK and runtime are unavailable on this host"),
        ]:
            report["cells"].append({"id": case, "result": "NOT RUN", "level": level, "reason": reason})
        path = ROOT / "docs/evidence/build-001-r2/handshake-matrix.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"cells": [(c["id"], c["result"]) for c in report["cells"]], "negative_manifest": report["negative_manifest"]}, indent=2))
        return 0 if all(c["result"] != "FAIL" for c in report["cells"]) and all(report["negative_manifest"].values()) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
