"""Verify worker hello and fixed refusals using local pipes, without a server."""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from download_frames import HELLO

STATUS = b"\x16\0\x01"


class DownloadWorkerSmoke(unittest.TestCase):
    def exchange(self, hello, request, status):
        with subprocess.Popen([WORKER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as worker:
            worker.stdin.write(hello)
            worker.stdin.flush()
            try:
                self.assertEqual(worker.stdout.read(8), hello)
                stdout, stderr = worker.communicate(request, timeout=5)
                self.assertEqual((worker.returncode, stdout, stderr), (0, STATUS + bytes([status]), b""))
            finally:
                if worker.poll() is None:
                    worker.kill()

    def test_exact_v2_hello_before_credentials_and_clean_invalid_frame_refusal(self):
        self.exchange(HELLO, b"INVALID!", 1)

    def test_v2_missing_identity_never_connects(self):
        with tempfile.TemporaryDirectory() as root:
            data = json.dumps({
                "host": "invalid.example", "tcp": 2222, "udp": None, "spa": None,
                "gatekeeper": "01" * 32, "executor": "02" * 32,
                "identity_dir": str(Path(root) / "missing"), "account": "fixture",
            }).encode()
            password = b"synthetic password"
            request = b"YRLD" + struct.pack("!HH", len(data), len(password)) + data + password
            # Keep the pipe open until status, rather than signalling owner EOF.
            with subprocess.Popen([WORKER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as worker:
                try:
                    worker.stdin.write(HELLO)
                    worker.stdin.flush()
                    self.assertEqual(worker.stdout.read(8), HELLO)
                    worker.stdin.write(request)
                    worker.stdin.flush()
                    self.assertEqual(worker.stdout.read(4), STATUS + b"\x02")
                    stdout, stderr = worker.communicate(timeout=5)
                    self.assertEqual((worker.returncode, stdout, stderr), (0, b"", b""))
                finally:
                    if worker.poll() is None:
                        worker.kill()

    def test_old_catalog_and_terminal_hello_remain_exact(self):
        for hello in (b"YRLF\0\x01\0\0", b"YRLT\0\x01\0\0"):
            with self.subTest(hello=hello):
                self.exchange(hello, b"INVALID!", 1)


if __name__ == "__main__":
    WORKER = sys.argv.pop(1)
    unittest.main()
