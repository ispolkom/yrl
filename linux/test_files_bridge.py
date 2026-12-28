"""State tests without subprocesses; pipe interoperability is tested separately."""
import queue
import threading
import unittest

from download_frames import DownloadResult
from files_bridge import FilesBridge
from terminal_frames import CatalogEvent, FilesEvent, FrameError


class FilesBridgeTest(unittest.TestCase):
    def setUp(self):
        bridge = object.__new__(FilesBridge)
        bridge._stop = threading.Event()
        bridge._lock = threading.Lock()
        bridge._incoming = queue.Queue(8)
        bridge._outgoing = queue.Queue(8)
        bridge._authenticated = True
        bridge._final = None
        bridge._catalog_deadline = bridge._download_deadline = None
        bridge._length = None
        bridge._bytes = bytearray()
        bridge._cancel_sent = bridge._progress_new = False
        bridge._progress = None
        bridge._write_wake = None
        self.bridge = bridge

    def test_one_operation_cancel_once_and_result_still_authoritative(self):
        b = self.bridge
        self.assertTrue(b.download(b"/file", b"/tmp/file"))
        self.assertFalse(b.download(b"/other", b"/tmp/other"))
        self.assertFalse(b.submit(b"/remote"))
        self.assertTrue(b.cancel_download())
        self.assertFalse(b.cancel_download())
        self.assertEqual(b._outgoing.get_nowait()[0], 6)
        self.assertEqual(b._outgoing.get_nowait()[0], 7)
        b._event(FilesEvent.DOWNLOAD_RESULT, b"\x01")  # publication won the race
        self.assertEqual(b.drain(), [(FilesEvent.DOWNLOAD_RESULT, DownloadResult.SAVED)])
        self.assertTrue(b.submit(b"/remote"))
        self.assertFalse(b.download(b"/file", b"/tmp/file"))
        b._event(FilesEvent.REFUSED, b"\x01")
        self.assertEqual(b.drain(), [(CatalogEvent.REFUSED, 1)])

    def test_many_small_progress_updates_are_coalesced_and_not_saved(self):
        b = self.bridge
        self.assertTrue(b.download(b"/file", b"/tmp/file"))
        for done in range(1001):
            b._event(FilesEvent.DOWNLOAD_PROGRESS, done.to_bytes(8, "big") + (1000).to_bytes(8, "big"))
        self.assertEqual(b.drain(), [(FilesEvent.DOWNLOAD_PROGRESS, (1000, 1000))])
        self.assertEqual(b.drain(), [])
        self.assertFalse(b.submit(b"/remote"))
        b._event(FilesEvent.DOWNLOAD_RESULT, b"\x03")
        self.assertEqual(b.drain(), [(FilesEvent.DOWNLOAD_RESULT, DownloadResult.DESTINATION_EXISTS)])

    def test_stale_malformed_or_reverse_progress_never_confirms_publication(self):
        b = self.bridge
        with self.assertRaises(FrameError):
            b._event(FilesEvent.DOWNLOAD_RESULT, b"\x01")
        self.assertTrue(b.download(b"/file", b"/tmp/file"))
        b._event(FilesEvent.DOWNLOAD_PROGRESS, bytes.fromhex("00000000000000030000000000000005"))
        with self.assertRaises(FrameError):
            b._event(FilesEvent.DOWNLOAD_PROGRESS, bytes.fromhex("00000000000000020000000000000005"))
        with self.assertRaises(FrameError):
            b._event(FilesEvent.DOWNLOAD_RESULT, b"\xff")
        self.assertEqual(b.drain(), [(FilesEvent.DOWNLOAD_PROGRESS, (3, 5))])


if __name__ == "__main__":
    unittest.main()
