#!/usr/bin/env python3
"""Check ordinary dispatch and the isolated CP2 negative-start executable."""
import json
import pathlib
import subprocess
import sys
import tempfile

def run(binary, args, d):
    return subprocess.run([binary, *args], cwd=d, capture_output=True, timeout=4,
                          env={"PATH": "/usr/bin:/bin", "HOME": d})
def require(condition):
    if not condition:
        raise RuntimeError("startup assertion failed")

def main(argv):
    default, probe, revision = argv
    default = str(pathlib.Path(default).resolve(strict=True))
    probe = str(pathlib.Path(probe).resolve(strict=True))
    with tempfile.TemporaryDirectory() as d:
        p = pathlib.Path(d) / "must-not-exist"
        expected_marker = b"CP2 managed startup probe: admission unavailable\n"
        args = [[role, str(p)] for role in ("audit", "broker", "executor", "firewall")]
        args += [[role, str(p), "127.0.0.1:0"] for role in ("gatekeeper", "serve")]
        args += [["init", str(p)], ["audit", "repair", str(p)], ["install", "layout", str(p)],
                 ["unknown"], [], ["build-capabilities", "extra"]]
        for argv in args:
            got = run(probe, argv, d)
            require(got.returncode == 78 and got.stdout == b"" and got.stderr == expected_marker)
            require(not list(pathlib.Path(d).iterdir()))
            print("DENIED_BEFORE_STATE", " ".join(argv[:2]) if len(argv) == 2 and argv[0] == "build-capabilities" else argv[0] if argv else "(missing)")
        exact = run(probe, ["build-capabilities"], d)
        old = run(default, ["build-capabilities"], d)
        require(exact.returncode == old.returncode == 0 and not exact.stderr and not old.stderr)
        instrumented = json.loads(exact.stdout)
        ordinary = json.loads(old.stdout)
        for value in (ordinary, instrumented):
            require(value["git_commit"] == revision and value["source_tree_clean"] is True)
        require(ordinary["component_role"] == "server")
        require(instrumented["component_role"] == "managed-start-probe")
        require(ordinary["compiled"]["cargo_features"] == [])
        require(instrumented["compiled"]["cargo_features"] == ["managed-start-probe"])
        instrumented["component_role"] = "server"
        instrumented["compiled"]["cargo_features"] = []
        require(instrumented == ordinary)
        legacy = run(default, ["unknown"], d)
        require(legacy.returncode == 1 and legacy.stderr.startswith(b"error: usage:"))
        require(not list(pathlib.Path(d).iterdir()))
        print("DIAGNOSTIC_DEFAULT_UNCHANGED")


if __name__ == "__main__":
    main(sys.argv[1:])
