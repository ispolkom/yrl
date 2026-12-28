"""Offline handshake checks against the actual opt-in terminal worker."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest

from smoke_worker_pipe import fixture_packet


HELLO = b"YRLT\0\x01\0\0"


def read_exact(pipe, count):
    deadline = time.monotonic() + 4
    chunks = bytearray()
    while len(chunks) < count:
        if not select.select([pipe], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError("terminal helper reply timed out")
        chunk = os.read(pipe.fileno(), count - len(chunks))
        if not chunk:
            raise EOFError("terminal helper reply ended")
        chunks += chunk
    return bytes(chunks)


class TerminalWorkerTest(unittest.TestCase):
    def spawn(self):
        child = subprocess.Popen([str(WORKER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self.reap, child)
        return child

    def reap(self, child):
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=4)

    def test_exact_hello_precedes_credentials_and_fixed_binary_reply(self):
        child = self.spawn()
        child.stdin.write(HELLO)
        self.assertEqual(read_exact(child.stdout, 8), HELLO)
        self.assertIsNone(child.poll())
        with tempfile.TemporaryDirectory() as folder:
            child.stdin.write(fixture_packet(Path(folder) / "missing"))
            self.assertEqual(read_exact(child.stdout, 4), b"\x16\x00\x01\x02")
        self.assertEqual(child.wait(timeout=4), 0)
        self.assertEqual(child.stdout.read(), b"")
        self.assertEqual(child.stderr.read(), b"")

    def test_wrong_version_gets_no_binary_hello(self):
        child = self.spawn()
        out, err = child.communicate(b"YRLT\0\x02\0\0", timeout=4)
        self.assertEqual((child.returncode, out, err), (1, b"invalid-settings\n", b""))

    def test_eof_after_hello_gets_only_binary_invalid_settings(self):
        child = self.spawn()
        child.stdin.write(HELLO)
        self.assertEqual(read_exact(child.stdout, 8), HELLO)
        out, err = child.communicate(timeout=4)
        self.assertEqual((child.returncode, out, err), (0, b"\x16\x00\x01\x01", b""))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_terminal_worker.py PATH-TO-YRL-DESKTOP-WORKER")
    WORKER = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
