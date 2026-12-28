"""Cross-language fixture for the candidate local pipe codec, no GTK or network."""
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from terminal_frames import Command, Decoder, Event, MAX_OUTPUT, encode


COMMANDS = b"".join([encode(Command.OPEN, struct.pack("!HH", 24, 80)),
                     encode(Command.INPUT, "й".encode()),
                     encode(Command.RESIZE, struct.pack("!HH", 1000, 1)),
                     encode(Command.CLOSE)])


class CrossLanguageFrames(unittest.TestCase):
    def invoke(self, packet):
        return subprocess.run([str(FIXTURE)], input=packet, capture_output=True,
                              timeout=3, check=False)

    def test_rust_reads_python_commands_and_python_reads_rust_events(self):
        result = self.invoke(COMMANDS)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        expected = [(Event.OUTPUT, b"authenticated\n\x14\0\0"), (Event.OUTPUT, b"x" * MAX_OUTPUT),
                    (Event.EXIT, struct.pack("!i", -123)), (Event.FAILED, b""), (Event.LOST, b"")]
        self.assertEqual(result.stdout, b"".join(encode(kind, data) for kind, data in expected))
        decoder = Decoder(Event)
        frames = []
        for offset in range(0, len(result.stdout), 127):
            decoder.push(result.stdout[offset:offset + 127])
            while (frame := decoder.pop()) is not None:
                frames.append(frame)
        decoder.finish()
        self.assertEqual(frames, expected)

    def test_incomplete_or_wrong_direction_has_no_output(self):
        for command in (COMMANDS[:-1], COMMANDS + b"x", encode(Event.OUTPUT, b"ordinary")):
            result = self.invoke(command)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b"", b""))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke_terminal_frames.py PATH-TO-RUST-FIXTURE")
    FIXTURE = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
