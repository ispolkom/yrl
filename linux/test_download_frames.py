import struct
import unittest

from download_frames import (HELLO, MAX_DOWNLOAD, MAX_PATH, PROGRESS, RESULT,
                             DownloadResult, cancel_download, decode_download_event, start_download)
from terminal_frames import FrameError


class DownloadFramesTest(unittest.TestCase):
    def test_exact_golden_request_matches_rust(self):
        self.assertEqual(HELLO, b"YRLF\0\x02\0\0")
        self.assertEqual(start_download(b"/a\xff", b"/tmp/x"), b"\x06\0\x0b\0\x03/a\xff/tmp/x")
        self.assertEqual(cancel_download(), b"\x07\0\0")

    def test_path_limits_and_ambiguous_names(self):
        for remote, local in [(b"/", b"/tmp/x"), (b"/a", b"/tmp/../x"),
                              (b"/a", b"/tmp/\0x"), (b"/a", b"/tmp/"),
                              (b"/a", b"relative"), (b"/a", b"//tmp"),
                              (b"/" + b"a" * MAX_PATH, b"/tmp/x"),
                              (b"/a", b"/" + b"x" * 256), (b"/a", "/not-bytes")]:
            with self.subTest(remote=remote[:20], local=local[:20]), self.assertRaises(FrameError):
                start_download(remote, local)

    def test_progress_does_not_imply_published(self):
        self.assertEqual(decode_download_event(PROGRESS, b"\0"*16), (0, 0))
        self.assertEqual(decode_download_event(PROGRESS, b"\0"*7+b"\3"+b"\0"*7+b"\5"), (3, 5))
        self.assertEqual(decode_download_event(RESULT, b"\x02"), DownloadResult.SAVED_SYNC_UNCONFIRMED)
        for kind, body in [(PROGRESS, b"\0"*15), (PROGRESS, struct.pack("!QQ", 3, 2)),
                           (PROGRESS, struct.pack("!QQ", 0, MAX_DOWNLOAD+1)),
                           (RESULT, b""), (RESULT, b"\xff"), (77, b"")]:
            with self.subTest(kind=kind, body=body), self.assertRaises(FrameError):
                decode_download_event(kind, body)


if __name__ == "__main__":
    unittest.main()
