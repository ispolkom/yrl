import struct
import unittest

from terminal_frames import (Command, Decoder, Event, FrameError, MAX_INPUT,
                             MAX_OUTPUT, READ_SIZE, encode)


class TerminalFramesTest(unittest.TestCase):
    def test_fragmentation_does_not_change_framing(self):
        frames = [(Command.OPEN, struct.pack("!HH", 24, 80)),
                  (Command.INPUT, "тест".encode() + b"\x03"),
                  (Command.RESIZE, struct.pack("!HH", 50, 132)),
                  (Command.CLOSE, b"")]
        packed = b"".join(encode(kind, data) for kind, data in frames)
        for cut in range(len(packed) + 1):
            with self.subTest(cut=cut):
                decoder = Decoder(Command)
                received = []
                for chunk in (packed[:cut], packed[cut:]):
                    decoder.push(chunk)
                    while (frame := decoder.pop()) is not None:
                        received.append(frame)
                decoder.finish()
                self.assertEqual(received, frames)

    def test_output_is_never_an_inner_control_frame(self):
        data = (b"authenticated\n" + encode(Event.EXIT, b"\x00" * 4)
                + encode(Event.LOST) + b'\0\xff')
        decoder = Decoder(Event)
        decoder.push(encode(Event.OUTPUT, data) + encode(Event.EXIT, struct.pack("!i", -1)))
        self.assertEqual(decoder.pop(), (Event.OUTPUT, data))
        self.assertEqual(decoder.pop(), (Event.EXIT, b"\xff" * 4))
        self.assertIsNone(decoder.pop())
        decoder.finish()

    def test_maximum_frame_survives_bounded_reads(self):
        for kind, direction, size in [(Command.INPUT, Command, MAX_INPUT),
                                      (Event.OUTPUT, Event, MAX_OUTPUT)]:
            data = b"x" * size
            packet = encode(kind, data)
            decoder = Decoder(direction)
            for offset in range(0, len(packet), READ_SIZE):
                decoder.push(packet[offset:offset + READ_SIZE])
                frame = decoder.pop()
                if offset + READ_SIZE < len(packet):
                    self.assertIsNone(frame)
            self.assertEqual(frame, (kind, data))
            decoder.finish()
            with self.assertRaises(FrameError):
                encode(kind, data + b"x")

    def test_wrong_kind_or_length_does_not_wait_for_payload(self):
        for kind, count in [(Command.INPUT, 1), (250, 1), (Event.OUTPUT, MAX_OUTPUT + 1),
                            (Event.EXIT, 0), (Event.FAILED, 64)]:
            decoder = Decoder(Event)
            decoder.push(struct.pack("!BH", kind, count))
            with self.assertRaisesRegex(FrameError, "invalid terminal frame"):
                decoder.pop()

    def test_resize_bounds_and_eof(self):
        for rows, cols in [(0, 1), (1, 0), (1001, 1), (1, 1001)]:
            dims = struct.pack("!HH", rows, cols)
            with self.assertRaises(FrameError):
                encode(Command.RESIZE, dims)
            d = Decoder(Command)
            d.push(struct.pack("!BH", Command.RESIZE, 4) + dims)
            with self.assertRaises(FrameError):
                d.pop()
        for partial in (b"\x11", b"\x11\x00\x02x"):
            d = Decoder(Event)
            d.push(partial)
            self.assertIsNone(d.pop())
            with self.assertRaisesRegex(FrameError, "incomplete terminal frame"):
                d.finish()

    def test_reads_and_buffer_are_bounded(self):
        d = Decoder(Event)
        with self.assertRaises(FrameError):
            d.push(b"x" * (READ_SIZE + 1))
        # A caller must drain buffered complete frames before taking many reads.
        for _ in range(5):
            d.push(b"x" * READ_SIZE)
        with self.assertRaisesRegex(FrameError, "buffer full"):
            d.push(b"x" * READ_SIZE)


if __name__ == "__main__":
    unittest.main()
