from pathlib import Path
import struct
import tempfile
import time
import unittest

from terminal_bridge import TerminalBridge
from terminal_frames import Command, Event, encode


class BridgeTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def wait(self, test):
        end = time.monotonic() + 6
        while not test():
            if time.monotonic() >= end:
                self.fail("terminal bridge test timed out")
            time.sleep(.005)

    def cleanup(self, bridge):
        bridge.stop()
        self.wait(lambda: bridge.finished is not None)

    def spawn(self, body):
        fixture = self.directory / "fixture"
        fixture.write_text("#!/usr/bin/python3\n" + body, encoding="utf-8")
        fixture.chmod(0o700)
        secret = bytearray(b"synthetic-only")
        bridge = TerminalBridge(b"request", secret, worker_detector=lambda: fixture)
        self.addCleanup(self.cleanup, bridge)
        return bridge, secret

    def test_mismatch_sends_no_credentials(self):
        target = self.directory / "received"
        bridge, secret = self.spawn(f"""
import sys
from pathlib import Path
inp=sys.stdin.buffer
out=sys.stdout.buffer
assert inp.read(8)==b'YRLT\\0\\x01\\0\\0'
out.write(b'invalid-settings\\n'); out.flush()
Path({str(target)!r}).write_bytes(inp.read())
""")
        self.wait(lambda: bridge.finished is not None)
        self.assertEqual(bridge.finished, "worker-unavailable")
        self.assertEqual(bridge.drain(), [])
        self.assertEqual(target.read_bytes(), b"")
        self.assertEqual(secret, bytes(len(secret)))

    def test_explicit_one_open_and_opaque_output(self):
        target = self.directory / "commands"
        data = b"authenticated\n" + encode(Event.SESSION_END, b"\x07") + b"\0"
        frames = encode(Event.OUTPUT, data) + encode(Event.EXIT, struct.pack("!i", -7))
        bridge, secret = self.spawn(f"""
import sys
from pathlib import Path
inp=sys.stdin.buffer
out=sys.stdout.buffer
hello=inp.read(8); out.write(hello); out.flush()
assert inp.read(21)==b'requestsynthetic-only'
out.write({encode(Event.AUTHENTICATED)!r}); out.flush()
commands=inp.read(7+5+3)
Path({str(target)!r}).write_bytes(commands)
out.write({frames + encode(Event.SESSION_END, bytes([6]))!r}); out.flush()
""")
        self.assertFalse(bridge.submit(Command.INPUT, b"hi"))
        read = []
        self.wait(lambda: (read.extend(bridge.drain()) or read))
        self.assertEqual(read, [(Event.AUTHENTICATED, b"")])
        geometry = struct.pack("!HH", 24, 80)
        self.assertTrue(bridge.submit(Command.OPEN, geometry))
        self.assertFalse(bridge.submit(Command.OPEN, geometry))
        self.assertTrue(bridge.submit(Command.INPUT, b"hi"))
        self.assertTrue(bridge.submit(Command.CLOSE))
        self.assertFalse(bridge.submit(Command.INPUT, b"lo"))
        self.wait(lambda: bridge.finished is not None)
        self.assertEqual(bridge.drain(), [(Event.OUTPUT, data), (Event.EXIT, struct.pack("!i", -7))])
        self.assertEqual(bridge.finished, "stopped-locally")
        self.assertEqual(target.read_bytes(), encode(Command.OPEN, geometry)
                         + encode(Command.INPUT, b"hi") + encode(Command.CLOSE))
        self.assertEqual(secret, bytes(len(secret)))

    def test_full_output_queue_cannot_grow_and_stops_worker(self):
        burst = encode(Event.OUTPUT, b"line\n") * 12
        bridge, _ = self.spawn(f"""
import sys
inp=sys.stdin.buffer
out=sys.stdout.buffer
out.write(inp.read(8)); out.flush()
assert inp.read(21)==b'requestsynthetic-only'
out.write({encode(Event.AUTHENTICATED)!r}); out.flush()
inp.read(7)
out.write({burst!r}); out.flush()
inp.read()
""")
        read = []
        self.wait(lambda: (read.extend(bridge.drain()) or read))
        self.assertEqual(read, [(Event.AUTHENTICATED, b"")])
        self.assertTrue(bridge.submit(Command.OPEN, struct.pack("!HH", 24, 80)))
        self.wait(lambda: bridge.finished is not None)
        self.assertEqual(bridge.finished, "worker-unavailable")
        self.assertEqual(len(bridge.drain()), 8)

    def test_stop_while_hello_waits_reaps_helper_and_wipes_buffer(self):
        launched = self.directory / "launched"
        bridge, secret = self.spawn(f"""
from pathlib import Path
import sys
assert sys.stdin.buffer.read(8)==b'YRLT\\0\\x01\\0\\0'
Path({str(launched)!r}).touch()
sys.stdin.buffer.read()
""")
        self.wait(launched.exists)
        bridge.stop()
        self.wait(lambda: bridge.finished is not None)
        self.assertEqual(bridge.finished, "stopped-locally")
        self.assertEqual(secret, bytes(len(secret)))
        self.assertEqual(bridge.drain(), [])


if __name__ == "__main__":
    unittest.main()
