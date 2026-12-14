#!/usr/bin/env python3
"""Read-only lab configuration; temporary files only in existing Debian VMs."""
import hashlib
import json
import pathlib
import select
import subprocess
import sys
from build_001_matrix import assess, CLASSICAL

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEY = pathlib.Path.home() / ".ssh/yrl-lab"
NODES = {"server": 22220, "client": 22221}
PROBES = {name: ROOT / "target/build-001-matrix" / name / "x86_64-unknown-linux-gnu/debug/examples/wire_compat_probe" for name in ("legacy", "negotiated")}


def ssh(node, command, timeout=20):
    args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-i", str(KEY), "-p", str(NODES[node]), "codex@127.0.0.1", command]
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=True).stdout.strip()


def scp(node, source, destination):
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-i", str(KEY), "-P", str(NODES[node]), str(source), f"codex@127.0.0.1:{destination}"], check=True, timeout=30)


def main():
    if not all(path.is_file() for path in PROBES.values()):
        raise RuntimeError("run build_001_matrix.py first")
    paths = {node: ssh(node, "mktemp -d /tmp/yrl-build001-XXXXXXXX") for node in NODES}
    results = []
    try:
        for node in NODES:
            for profile, source in PROBES.items():
                dest = f"{paths[node]}/{profile}"
                scp(node, source, dest)
                ssh(node, f"chmod 700 {dest}")
                actual = ssh(node, f"sha256sum {dest}").split()[0]
                if actual != hashlib.sha256(source.read_bytes()).hexdigest():
                    raise RuntimeError(f"guest artifact hash mismatch: {node}/{profile}")
        server_pub = ssh("server", f"{paths['server']}/legacy keygen {paths['server']}/keys")
        client_pub = ssh("client", f"{paths['client']}/legacy keygen {paths['client']}/keys")
        cases = [("legacy_to_legacy", "legacy", "legacy", CLASSICAL), ("legacy_to_negotiated", "legacy", "negotiated", None), ("negotiated_to_legacy", "negotiated", "legacy", None)]
        for index, (name, client, server, expected_profile) in enumerate(cases):
            port = 23410 + index
            remote = f"{paths['server']}/{server} server 192.168.77.11:{port} {paths['server']}/keys {client_pub}"
            args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-i", str(KEY), "-p", str(NODES["server"]), "codex@127.0.0.1", remote]
            proc = subprocess.Popen(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=1)
            try:
                ready, _, _ = select.select([proc.stdout], [], [], 10)
                if not ready or proc.stdout.readline().strip() != "READY":
                    raise RuntimeError("guest server probe did not become ready")
                command = f"{paths['client']}/{client} client 192.168.77.11:{port} {paths['client']}/keys {server_pub}"
                args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-i", str(KEY), "-p", str(NODES["client"]), "codex@127.0.0.1", command]
                outcome = subprocess.run(args, text=True, capture_output=True, timeout=12)
                server_out, server_err = proc.communicate(timeout=12)
                observed = {"client_rc": outcome.returncode, "server_rc": proc.returncode,
                            "client_out": outcome.stdout.strip(), "server_out": server_out.strip(),
                            "client_err": outcome.stderr.strip(), "server_err": server_err.strip()}
                results.append({"id": name, "client": client, "server": server, "level": "handshake", "scope": "existing Debian server/client VMs; no SPA or installed services", "expected": f"profile 0x{expected_profile:08x}" if expected_profile is not None else "safe-refusal", "observed": observed, "result": "PASS" if assess(observed, expected_profile) else "FAIL"})
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
    finally:
        for node, path in paths.items():
            ssh(node, f"rm -rf -- {path}")
    evidence = ROOT / "docs/evidence/build-001-r2/vm-handshake-matrix.json"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps({"schema_version": 1, "cells": results, "probe_sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in PROBES.items()}, "source": "existing BSI Debian VMs"}, indent=2) + "\n")
    print(json.dumps(results, indent=2))
    return 0 if all(row["result"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
