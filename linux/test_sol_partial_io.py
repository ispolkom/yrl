"""Offline local copy under finite ordinary synthetic I/O faults."""
import errno
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from local_catalog import LocalFileStamp
from local_copy import CopyError, CopyNoSpace, copy_new_local
from local_integrity import CHUNK


class PartialIoTests(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        base = Path(scope.name).resolve()
        self.src = base / "source"
        self.out = base / "output"
        self.out.mkdir()
        self.dst = self.out / "dest"
        self.payload = bytes(range(251)) * (CHUNK // 251 + 4)
        self.src.write_bytes(self.payload)
        self.stamp = LocalFileStamp.from_stat(self.src.stat())

    def copy(self):
        return copy_new_local(os.fsencode(self.src), len(self.payload), self.stamp,
                              os.fsencode(self.dst), threading.Event())

    def assert_original(self):
        self.assertEqual(self.src.read_bytes(), self.payload)
        self.assertEqual(LocalFileStamp.from_stat(self.src.stat()), self.stamp)

    def assert_rejected(self):
        self.assert_original()
        self.assertEqual(list(self.out.iterdir()), [])

    def assert_saved(self, result):
        self.assert_original()
        self.assertEqual(result.bytes_copied, len(self.payload))
        self.assertEqual(result.sha256, hashlib.sha256(self.payload).hexdigest())
        self.assertFalse(result.warning)
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assertEqual(list(self.out.iterdir()), [self.dst])

    def test_short_reads_and_partial_writes_are_completed(self):
        real_read, real_write = os.read, os.write
        reads, writes = [], []

        def limited_read(fd, size):
            data = real_read(fd, min(size, 100000))
            reads.append((size, len(data)))
            return data

        def limited_write(fd, data):
            n = real_write(fd, data[:4093])
            writes.append((len(data), n))
            return n

        with patch("local_copy.os.read", side_effect=limited_read), patch("local_copy.os.write", side_effect=limited_write):
            result = self.copy()

        self.assertTrue(any(0 < actual < requested for requested, actual in reads))
        self.assertTrue(any(0 < actual < requested for requested, actual in writes))
        self.assertEqual(sum(actual for _, actual in writes), len(self.payload))
        # Two ordinary full reads: source and staged readback.
        self.assertEqual(sum(actual for _, actual in reads), 2 * len(self.payload))
        self.assert_saved(result)

    def test_early_eof_after_real_prefix_refuses_publication(self):
        real_read = os.read
        lengths = []

        def premature_eof(fd, size):
            data = real_read(fd, min(size, 4096)) if not lengths else b""
            lengths.append(len(data))
            return data

        with patch("local_copy.os.read", side_effect=premature_eof):
            with self.assertRaisesRegex(CopyError, "source changed while reading"):
                self.copy()
        self.assertEqual(len(lengths), 2)
        self.assertGreater(lengths[0], 0)
        self.assertLess(lengths[0], len(self.payload))
        self.assertEqual(lengths[1], 0)
        self.assert_rejected()

    def test_zero_write_after_real_partial_write_refuses_publication(self):
        real_write = os.write
        writes = []

        def zero_after_prefix(fd, data):
            n = real_write(fd, data[:4093]) if not writes else 0
            writes.append(n)
            return n

        with patch("local_copy.os.write", side_effect=zero_after_prefix):
            with self.assertRaisesRegex(CopyError, "staging write incomplete"):
                self.copy()
        self.assertEqual(len(writes), 2)
        self.assertGreater(writes[0], 0)
        self.assertLess(writes[0], len(self.payload))
        self.assertEqual(writes[1], 0)
        self.assert_rejected()

    def test_enospc_after_real_partial_write_refuses_then_clean_retry(self):
        real_write = os.write
        attempts = []

        def full_after_prefix(fd, data):
            if attempts:
                attempts.append(None)
                raise OSError(errno.ENOSPC, "synthetic full")
            n = real_write(fd, data[:4093])
            attempts.append(n)
            return n

        with patch("local_copy.os.write", side_effect=full_after_prefix):
            with self.assertRaises(CopyNoSpace):
                self.copy()

        self.assertEqual(len(attempts), 2)
        self.assertGreater(attempts[0], 0)
        self.assertLess(attempts[0], len(self.payload))
        self.assertIsNone(attempts[1])
        self.assert_rejected()
        self.assert_saved(self.copy())
