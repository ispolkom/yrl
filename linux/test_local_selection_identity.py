"""Local-only selection identity across listing, hashing and copy queue."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from local_catalog import read_local_catalog, LocalFileStamp
from local_copy import CopyError, copy_new_local
from local_copy_queue import plan, run, State
from local_integrity import IntegrityError, local_digest


class SelectionIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / 'Яна.txt'
        self.source.write_bytes(b'old')
        self.destination = self.root / 'out'
        self.destination.mkdir()
        self.cancel = threading.Event()
        self.selected = self.selection(self.source)

    def selection(self, source):
        snap = read_local_catalog(os.fsencode(source.parent))
        row = next(row for row in snap.entries if row.raw_name == os.fsencode(source.name))
        return snap.child(row), row.size, row.stamp

    def replacement(self):
        old = self.source.stat()
        new = self.root / 'replacement'
        new.write_bytes(b'new')
        os.utime(new, ns=(old.st_atime_ns, old.st_mtime_ns))
        os.replace(new, self.source)
        self.assertNotEqual(old.st_ino, self.source.stat().st_ino)
        self.assertEqual(old.st_mtime_ns, self.source.stat().st_mtime_ns)
        self.assertEqual(old.st_size, self.source.stat().st_size)

    def copy(self, selection):
        return copy_new_local(*selection, os.fsencode(self.destination / self.source.name), self.cancel)

    def assert_no_copy(self):
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_exact_unchanged_selection_digest_and_copy(self):
        self.assertIsInstance(self.selected[2], LocalFileStamp)
        want = hashlib.sha256(b'old').hexdigest()
        self.assertEqual(local_digest(*self.selected, self.cancel), want)
        self.assertEqual(self.copy(self.selected).sha256, want)
        self.assertEqual((self.destination / self.source.name).read_bytes(), b'old')

    def test_replacement_same_size_and_exact_timestamp_refused(self):
        self.replacement()
        with self.assertRaises(IntegrityError):
            local_digest(*self.selected, self.cancel)
        with self.assertRaises(CopyError):
            self.copy(self.selected)
        self.assert_no_copy()
        self.assertEqual(self.source.read_bytes(), b'new')
        self.assertEqual(self.copy(self.selection(self.source)).sha256, hashlib.sha256(b'new').hexdigest())

    def test_change_within_displayed_second_refused(self):
        old = self.source.stat()
        self.source.write_bytes(b'new')
        sec = old.st_mtime_ns // 10**9
        other_ns = sec * 10**9 + (old.st_mtime_ns % 10**9 + 1) % 10**9
        os.utime(self.source, ns=(old.st_atime_ns, other_ns))
        # Same displayed whole second, different exact timestamp.
        self.assertEqual(old.st_mtime_ns // 10**9, self.source.stat().st_mtime_ns // 10**9)
        with self.assertRaises(IntegrityError):
            local_digest(*self.selected, self.cancel)
        with self.assertRaises(CopyError):
            self.copy(self.selected)
        self.assert_no_copy()

    def test_queue_does_not_copy_replacement_and_continues(self):
        another = self.root / 'other.txt'
        another.write_bytes(b'ok')
        items = plan((self.selected, self.selection(another)), os.fsencode(self.destination))
        self.replacement()
        results = run(items, self.cancel, lambda rows: None)
        self.assertEqual([row.state for row in results], [State.FAILED, State.SAVED])
        self.assertEqual(list(self.destination.iterdir()), [self.destination / another.name])
        self.assertEqual((self.destination / another.name).read_bytes(), b'ok')
        self.assertEqual(self.source.read_bytes(), b'new')


if __name__ == '__main__':
    unittest.main()
