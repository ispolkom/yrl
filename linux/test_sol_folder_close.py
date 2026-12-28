"""Finite synthetic close error after a real local descriptor close."""
import errno
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from local_catalog import read_local_catalog
from local_folder import create_local_folder, FolderExists


class FolderCloseResult(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.parent = Path(scope.name).resolve() / "parent"
        self.parent.mkdir()
        self.snapshot = read_local_catalog(os.fsencode(self.parent))
        self.mkdir_attempts = []
        self.close_attempts = []

    def inject_close_failure(self, name):
        real_mkdir, real_close = os.mkdir, os.close
        captured = []
        expected = name.encode("utf-8")

        def mkdir(path, *args, **kwargs):
            if path == expected:
                fd = kwargs.get("dir_fd")
                self.assertIsNotNone(fd)
                captured.append(fd)
                self.mkdir_attempts.append(fd)
            return real_mkdir(path, *args, **kwargs)

        def close(fd):
            if captured and fd == captured[0]:
                self.close_attempts.append(fd)
                # Repeated close attempts must fail the test, not close again.
                self.assertEqual(len(self.close_attempts), 1)
                real_close(fd)
                raise OSError(errno.EIO, "synthetic post-close error")
            return real_close(fd)

        # Only the captured held directory descriptor receives the injected
        # error. All other operations are uninterrupted real local syscalls.
        return patch.multiple("local_folder.os", mkdir=mkdir, close=close)

    def test_post_creation_close_failure_reports_unconfirmed_without_deletion(self):
        with self.inject_close_failure("new"):
            result = create_local_folder(self.snapshot, "new")
        self.assertEqual(result.status, "unconfirmed")
        self.assertTrue((self.parent / "new").is_dir())
        self.assertEqual([p.name for p in self.parent.iterdir()], ["new"])
        self.assertEqual(len(self.mkdir_attempts), 1)
        self.assertEqual(self.close_attempts, self.mkdir_attempts)

    def test_existing_name_close_failure_does_not_mask_conflict(self):
        existing = self.parent / "held"
        existing.write_bytes(b"synthetic preserve")
        before = existing.stat()
        with self.inject_close_failure("held"), self.assertRaises(FolderExists):
            create_local_folder(self.snapshot, "held")
        after = existing.stat()
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(existing.read_bytes(), b"synthetic preserve")
        self.assertEqual([p.name for p in self.parent.iterdir()], ["held"])
        self.assertEqual(len(self.mkdir_attempts), 1)
        self.assertEqual(self.close_attempts, self.mkdir_attempts)
