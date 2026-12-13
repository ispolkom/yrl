#!/usr/bin/env python3
"""Isolated cross-build Gatekeeper handshake matrix; no system network changes."""
import hashlib
import json
import os
import pathlib
import select
import socket
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = {"legacy": "", "negotiated": "crypto-profiles", "pq": "pq-hybrid"}
EXPECTED = {"legacy": "", "negotiated": "crypto-profiles", "pq": "crypto-profiles,pq-hybrid"}
CASES = [
    ("legacy_to_negotiated", "legacy", "negotiated", False, None, None),
    ("negotiated_to_legacy", "negotiated", "legacy", False, None, None),
    ("pq_required_to_classical", "pq", "negotiated", False, "pq", None),
    ("legacy_to_legacy", "legacy", "legacy", True, None, None),
    ("negotiated_to_negotiated", "negotiated", "negotiated", True, None, None),
    ("pq_required_to_pq", "pq", "pq", True, "pq", "pq"),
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
        return result.returncode == 0 and process.returncode == 0, result.stdout.strip(), result.stderr.strip(), server_out.strip(), server_err.strip()
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()


def negative_manifest_tests(binary, manifest, features, directory):
    tool = [sys.executable, str(ROOT / "tools/build_manifest.py"), "verify", "--artifact", str(binary), "--probe", str(binary), "--manifest", str(manifest), "--expected-features", features]
    data = json.loads(manifest.read_text())
    results = {}
    altered = directory / "tampered.json"
    data["compiled"]["wire_format"] = "forged"
    altered.write_text(json.dumps(data))
    results["tampered_manifest"] = command([*tool[:tool.index("--manifest") + 1], str(altered), *tool[tool.index("--manifest") + 2:]]).returncode != 0
    data = json.loads(manifest.read_text())
    data["compiled"]["cargo_features"] = ["crypto-profiles"]
    altered.write_text(json.dumps(data))
    results["forged_feature_manifest"] = command([*tool[:tool.index("--manifest") + 1], str(altered), *tool[tool.index("--manifest") + 2:]]).returncode != 0
    data = json.loads(manifest.read_text())
    data["component_role"] = "server"
    altered.write_text(json.dumps(data))
    results["forged_component_role"] = command([*tool[:tool.index("--manifest") + 1], str(altered), *tool[tool.index("--manifest") + 2:]]).returncode != 0
    wrong = "crypto-profiles" if features != "crypto-profiles" else ""
    results["false_feature_description"] = command([*tool[:tool.index("--expected-features") + 1], wrong]).returncode != 0
    changed = directory / binary.name
    changed.write_bytes(binary.read_bytes() + b"tampered")
    results["artifact_hash_mismatch"] = command([*tool[:tool.index("--artifact") + 1], str(changed), *tool[tool.index("--artifact") + 2:]]).returncode != 0
    false_core = json.loads(manifest.read_text())
    false_core["compiled"]["wire_format"] = "negotiated-v1"
    fake_probe = directory / "false-core-probe"
    fake_probe.write_text("#!/usr/bin/env python3\nprint(" + repr(json.dumps({k: v for k, v in false_core.items() if k not in ("artifact", "build_class")})) + ")\n")
    fake_probe.chmod(0o700)
    create = [sys.executable, str(ROOT / "tools/build_manifest.py"), "create", "--artifact", str(binary), "--probe", str(fake_probe), "--role", "handshake-probe", "--expected-features", features, "--output", str(directory / "should-not-exist.json")]
    results["false_core_wire_description"] = command(create).returncode != 0
    false_core["compiled"]["wire_format"] = "legacy-v1"
    false_core["compiled"]["cargo_features"] = ["crypto-profiles"]
    fake_probe.write_text("#!/usr/bin/env python3\nprint(" + repr(json.dumps({k: v for k, v in false_core.items() if k not in ("artifact", "build_class")})) + ")\n")
    results["false_core_feature_description"] = command(create).returncode != 0
    return results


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
        report["negative_manifest"] = negative_manifest_tests(*built["legacy"], PROFILES["legacy"], output)
        for name, client, server, should_succeed, cp, sp in CASES:
            success, client_out, client_err, server_out, server_err = handshake(built[client][0], built[server][0], client_dir, server_dir, server_public.stdout.strip(), client_public.stdout.strip(), cp, sp)
            correct = success == should_succeed and (not success or ("OK" in client_out and "OK" in server_out))
            report["cells"].append({"id": name, "client": client, "server": server, "expected": "success" if should_succeed else "safe-refusal", "observed": "success" if success else "refusal", "result": "PASS" if correct else "FAIL", "level": "handshake", "client_error": client_err[:160], "server_error": server_err[:160]})
        stranger_dir = output / "stranger"
        stranger = command([str(built["legacy"][0]), "keygen", str(stranger_dir)])
        if stranger.returncode: raise RuntimeError("stranger key generation failed")
        success, _, client_err, _, server_err = handshake(built["legacy"][0], built["legacy"][0], stranger_dir, server_dir, server_public.stdout.strip(), client_public.stdout.strip(), None, None)
        report["cells"].append({"id": "unknown_device_key", "client": "legacy", "server": "legacy", "expected": "safe-refusal", "observed": "success" if success else "refusal", "result": "FAIL" if success else "PASS", "level": "handshake", "client_error": client_err[:160], "server_error": server_err[:160]})
        success, _, client_err, _, server_err = handshake(built["legacy"][0], built["legacy"][0], client_dir, server_dir, stranger.stdout.strip(), client_public.stdout.strip(), None, None)
        report["cells"].append({"id": "wrong_gatekeeper_pin", "client": "legacy", "server": "legacy", "expected": "safe-refusal", "observed": "success" if success else "refusal", "result": "FAIL" if success else "PASS", "level": "handshake", "client_error": client_err[:160], "server_error": server_err[:160]})
        for case, feature in [("saved_pq_floor_refuses_classical_offer", "pq-hybrid"), ("damaged_profile_floor_refuses_open", "pq-hybrid")]:
            result = command(["cargo", "test", "--locked", "-p", "yrl", "--no-default-features", "--features", feature, "--test", "crypto_profiles", case], env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target/build-001-matrix/policy-tests")})
            report["cells"].append({"id": case, "client": "pq", "server": "classical", "expected": "safe-refusal", "observed": "refusal" if result.returncode == 0 else "test-failure", "result": "PASS" if result.returncode == 0 and "1 passed" in result.stdout else "FAIL", "level": "handshake", "scope": "policy-unit only", "client_error": result.stderr[-300:] if result.returncode else ""})
        for case, suite, feature, cargo_feature in [
            ("wrong_executor_pin", "threats", "build001_wrong_executor_pin_refuses_login", None),
            ("wrong_password", "login", "l2_every_kind_of_wrong_attempt_looks_the_same", None),
            ("opaque_required_rejects_legacy_login", "login", "build001_opaque_required_rejects_legacy_login", "opaque-rfc9807"),
        ]:
            args = ["cargo", "test", "--locked", "-p", "yrl", "--test", suite]
            if cargo_feature: args += ["--features", cargo_feature]
            args += [feature, "--", "--test-threads=1"]
            result = command(args, env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target/build-001-matrix/policy-tests")})
            report["cells"].append({"id": case, "expected": "safe-refusal", "observed": "refusal" if result.returncode == 0 else "test-failure", "result": "PASS" if result.returncode == 0 and "1 passed" in result.stdout else "FAIL", "level": "handshake" if case == "wrong_executor_pin" else "LOGIN", "scope": "source-integration", "client_error": result.stderr[-300:] if result.returncode else ""})
        for case, level, reason in [
            ("new_artifact_spa_admission", "SPA", "new distributed artifacts were not run in a protected guest"),
            ("fido_required_authentication", "LOGIN", "no fresh FIDO-required account mismatch run"),
            ("linux_cli_to_linux_deb", "installed-system", "new preview client was not exercised against an installed exact DEB"),
            ("windows_gui_to_linux_deb", "installed-system", "new Windows package was not installed with the exact DEB"),
            ("android_apk_to_linux_deb", "installed-system", "Android SDK/NDK and runtime are unavailable on this host"),
        ]:
            report["cells"].append({"id": case, "result": "NOT RUN", "level": level, "reason": reason})
        path = ROOT / "docs/evidence/build-001"
        path.mkdir(parents=True, exist_ok=True)
        (path / "handshake-matrix.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"cells": [(c["id"], c["result"]) for c in report["cells"]], "negative_manifest": report["negative_manifest"]}, indent=2))
        return 0 if all(c["result"] != "FAIL" for c in report["cells"]) and all(report["negative_manifest"].values()) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
