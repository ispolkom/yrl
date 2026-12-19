"""Offline smoke checks against the actual yrl-desktop-worker executable."""
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import tempfile
import unittest


def fixture_packet(directory):
    config = json.dumps({
        "host": "node.example", "tcp": 2222, "udp": None, "spa": 2224,
        "gatekeeper": "01" * 32, "executor": "02" * 32,
        "identity_dir": str(directory), "account": "synthetic-account",
    }).encode("utf-8")
    secret = b"synthetic-worker-password"
    return struct.pack("!4sHH", b"YRLD", len(config), len(secret)) + config + secret


class WorkerSmoke(unittest.TestCase):
    def spawn(self, *args, **kwargs):
        return subprocess.Popen([str(WORKER), *args], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, **kwargs)

    def test_missing_identity_is_safe_and_does_not_start_network(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "missing-fixture"
            with self.spawn(stdin=subprocess.PIPE) as worker:
                try:
                    worker.stdin.write(fixture_packet(path))
                    worker.stdin.flush()
                    ready, _, _ = select.select([worker.stdout], [], [], 5)
                    self.assertTrue(ready, "worker status timed out")
                    self.assertEqual(os.read(worker.stdout.fileno(), 64),
                                     b"identity-unavailable\n")
                    self.assertEqual(worker.wait(timeout=5), 0)
                    self.assertEqual(worker.stdout.read(), b"")
                    self.assertEqual(worker.stderr.read(), b"")
                finally:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=5)

    def test_wrong_version_and_non_pipe_do_not_accept_credentials(self):
        cases = (({"input": b"BAD!\x00\x01\x00\x00"}, b"invalid-settings\n"),
                 ({"stdin": subprocess.DEVNULL}, b"invalid-settings\n"))
        for kwargs, expected in cases:
            with self.subTest(kwargs=kwargs):
                run = subprocess.run([str(WORKER)], capture_output=True, timeout=5, **kwargs)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (1, expected, b""))

    def test_no_arguments_accepted(self):
        with self.spawn("unexpected", stdin=subprocess.DEVNULL) as worker:
            stdout, stderr = worker.communicate(timeout=5)
            self.assertEqual((worker.returncode, stdout, stderr), (1, b"invalid-settings\n", b""))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_worker_pipe.py PATH-TO-YRL-DESKTOP-WORKER")
    WORKER = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
