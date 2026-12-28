"""Explicit synthetic local files only; no service, socket or user data."""
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from local_copy import CopyCancelled, CopyCleanupError, CopyError, CopyExists, copy_new_local
from local_integrity import CHUNK, MAX_BYTES


class LocalCopyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "Отчёт 😀.txt"
        self.dest = self.root / "Новый файл.txt"
        self.source.write_bytes(b"fixture" * 100)
        self.cancel = threading.Event()

    def call(self, progress=lambda *_: None, source=None, dest=None):
        source = self.source if source is None else source
        dest = self.dest if dest is None else dest
        info = source.lstat()
        return copy_new_local(os.fsencode(source), info.st_size, int(info.st_mtime),
                              os.fsencode(dest), self.cancel, progress)

    def no_stage(self):
        self.assertEqual(list(self.root.glob(".yrl-local-*")), [])

    def test_enospc_before_publication_cleanup_and_no_false_warning(self):
        import errno
        from local_copy import CopyNoSpace
        before=self.source.read_bytes()
        with patch("local_copy.os.write",side_effect=OSError(errno.ENOSPC,"synthetic full")):
            with self.assertRaises(CopyNoSpace):self.call()
        self.assertFalse(self.dest.exists());self.assertEqual(self.source.read_bytes(),before);self.no_stage()
    def test_enospc_cleanup_uncertainty_has_priority(self):
        import errno
        real=os.rmdir
        original=self.source.read_bytes()
        with patch("local_copy.os.write",side_effect=OSError(errno.ENOSPC,"synthetic full")), patch("local_copy.os.rmdir",side_effect=OSError(errno.EIO,"synthetic cleanup")):
            with self.assertRaises(CopyCleanupError):self.call()
        self.assertFalse(self.dest.exists());self.assertEqual(self.source.read_bytes(),original)
        for path in self.root.glob('.yrl-local-*'):real(path)

    def test_exact_copy_verify_and_private_mode(self):
        data = b"x" * (CHUNK * 2 + 5)
        self.source.write_bytes(data)
        observed = []
        result = self.call(progress=lambda *p: observed.append(p))
        self.assertEqual(result.bytes_copied, len(data))
        self.assertEqual(result.sha256, hashlib.sha256(data).hexdigest())
        self.assertFalse(result.warning)
        self.assertEqual(self.dest.read_bytes(), data)
        self.assertEqual(self.source.read_bytes(), data)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
        self.assertIn(("verify", len(data), len(data)), observed)
        self.no_stage()

    def test_empty(self):
        self.source.write_bytes(b"")
        result = self.call()
        self.assertEqual(result.sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(self.dest.stat().st_size, 0)
        self.no_stage()

    def test_existing_destination_untouched(self):
        self.dest.write_bytes(b"old")
        before = self.dest.stat()
        with self.assertRaises(CopyExists):
            self.call()
        self.assertEqual(self.dest.read_bytes(), b"old")
        self.assertEqual(self.dest.stat().st_ino, before.st_ino)
        self.no_stage()

    def test_name_appears_during_copy(self):
        def progress(phase, done, total):
            if phase == "verify" and done == total:
                self.dest.write_bytes(b"new name")
        with self.assertRaises(CopyExists):
            self.call(progress)
        self.assertEqual(self.dest.read_bytes(), b"new name")
        self.no_stage()

    def test_cancel_before_and_during(self):
        self.cancel.set()
        with self.assertRaises(CopyCancelled):
            self.call()
        self.cancel.clear()
        self.source.write_bytes(b"x" * (CHUNK + 5))
        with self.assertRaises(CopyCancelled):
            self.call(lambda phase, done, total: self.cancel.set() if phase == "copy" and done else None)
        self.assertFalse(self.dest.exists())
        self.no_stage()

    def test_cancel_during_verification(self):
        with self.assertRaises(CopyCancelled):
            self.call(lambda phase, done, total: self.cancel.set() if phase == "verify" and done else None)
        self.assertFalse(self.dest.exists())
        self.no_stage()

    def test_source_change_refusal(self):
        def progress(phase, done, total):
            if phase == "copy" and done:
                with self.source.open("ab") as stream:
                    stream.write(b"x")
        with self.assertRaises(CopyError):
            self.call(progress)
        self.assertFalse(self.dest.exists())
        self.no_stage()

    def test_symlink_and_fifo_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (link, fifo, self.root):
            with self.subTest(path=path):
                with self.assertRaises(CopyError):
                    self.call(source=path)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(CopyError):
            self.call(dest=alias / "new")
        self.assertFalse(self.dest.exists())
        self.no_stage()

    def test_destination_symlink_untouched(self):
        self.dest.symlink_to(self.source)
        with self.assertRaises(CopyExists):
            self.call()
        self.assertTrue(self.dest.is_symlink())
        self.no_stage()

    def test_no_overwriting_fallback_if_link_unsupported(self):
        with patch("local_copy.os.link", side_effect=OSError("unsupported")):
            with self.assertRaises(CopyError):
                self.call()
        self.assertFalse(self.dest.exists())
        self.no_stage()

    def test_cancel_after_atomic_publish_is_not_reported_cancelled(self):
        real = os.link
        def link(*args, **kwargs):
            real(*args, **kwargs)
            self.cancel.set()
        with patch("local_copy.os.link", side_effect=link):
            result = self.call()
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.assertEqual(result.sha256, hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.no_stage()

    def test_postpublication_sync_failure_reports_saved_warning(self):
        real = os.fsync
        calls = 0
        def fsync(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("fixture directory sync failure")
            return real(fd)
        with patch("local_copy.os.fsync", side_effect=fsync):
            result = self.call()
        self.assertTrue(result.warning)
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.no_stage()

    def test_staging_cleanup_failure_is_not_silent(self):
        real = os.unlink
        with patch("local_copy.os.unlink", side_effect=OSError("fixture cleanup failure")):
            with self.assertRaises(CopyCleanupError):
                self.call(lambda phase, done, total: self.cancel.set() if phase == "copy" and done else None)
        self.assertFalse(self.dest.exists())
        stages = list(self.root.glob(".yrl-local-*"))
        self.assertEqual(len(stages), 1)
        real(stages[0]/"data")
        stages[0].rmdir()

    def test_invalid_or_over_limit(self):
        for size in (-1, MAX_BYTES+1):
            with self.assertRaises(CopyError):
                copy_new_local(os.fsencode(self.source),size,0,os.fsencode(self.dest),self.cancel)
        for path in (b"relative", b"/tmp/../x", b"/"):
            with self.assertRaises(CopyError):
                copy_new_local(os.fsencode(self.source),self.source.stat().st_size,
                               int(self.source.stat().st_mtime),path,self.cancel)
        self.no_stage()

    def test_descriptor_release(self):
        count = len(os.listdir("/proc/self/fd"))
        for _ in range(10):
            self.call()
            self.dest.unlink()
        self.assertEqual(len(os.listdir("/proc/self/fd")),count)


if __name__ == "__main__":
    unittest.main()
