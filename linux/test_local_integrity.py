"""Artificial local files only; no service, socket, or private input."""
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path

from local_integrity import CHUNK, MAX_BYTES, DigestComparison, IntegrityCancelled, IntegrityError, compare_digest, local_digest


class LocalIntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "Отчёт 😀.txt"
        self.path.write_bytes(b"abc")
        self.cancel = threading.Event()

    def call(self, path=None, progress=lambda *_: None):
        path = self.path if path is None else path
        info = path.lstat()
        return local_digest(os.fsencode(path), info.st_size, int(info.st_mtime), self.cancel, progress)

    def test_known_vector(self):
        progress = []
        self.assertEqual(self.call(progress=lambda *p: progress.append(p)), hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(progress, [(0, 3), (3, 3)])
        self.assertEqual(self.path.read_bytes(), b"abc")

    def test_empty(self):
        self.path.write_bytes(b"")
        self.assertEqual(self.call(), hashlib.sha256(b"").hexdigest())

    def test_chunk_boundary(self):
        data = b"x" * (CHUNK * 2 + 5)
        self.path.write_bytes(data)
        progress = []
        self.assertEqual(self.call(progress=lambda *p: progress.append(p)), hashlib.sha256(data).hexdigest())
        self.assertEqual([x[0] for x in progress], [0, CHUNK, CHUNK*2, len(data)])

    def test_large_selection_refused(self):
        with self.assertRaises(IntegrityError):
            local_digest(os.fsencode(self.path), MAX_BYTES + 1, 0, self.cancel)

    def test_snapshot_metadata_mismatch(self):
        with self.assertRaises(IntegrityError):
            local_digest(os.fsencode(self.path), 4, int(self.path.stat().st_mtime), self.cancel)
        with self.assertRaises(IntegrityError):
            local_digest(os.fsencode(self.path), 3, int(self.path.stat().st_mtime) - 1, self.cancel)

    def test_link_and_ancestor_link_refused(self):
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaises(IntegrityError):
            self.call(link)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(IntegrityError):
            self.call(alias / self.path.name)

    def test_special_file_refused(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(IntegrityError):
            self.call(fifo)
        with self.assertRaises(IntegrityError):
            self.call(self.root)

    def test_cancel_before_and_during_read(self):
        self.cancel.set()
        with self.assertRaises(IntegrityCancelled):
            self.call()
        self.cancel.clear()
        self.path.write_bytes(b"x" * (CHUNK + 1))
        with self.assertRaises(IntegrityCancelled):
            self.call(progress=lambda done, _: self.cancel.set() if done else None)

    def test_changed_file_no_digest(self):
        self.path.write_bytes(b"x" * (CHUNK + 1))
        def grow(done, _):
            if done == CHUNK:
                with self.path.open("ab") as stream:
                    stream.write(b"y")
        with self.assertRaises(IntegrityError):
            self.call(progress=grow)

    def test_replaced_name_no_digest(self):
        replacement = self.root / "new"
        replacement.write_bytes(b"abc")
        def replace(done, _):
            if done:
                os.replace(replacement, self.path)
        with self.assertRaises(IntegrityError):
            self.call(progress=replace)

    def test_invalid_path_and_missing(self):
        for path in (b"relative", b"/", b"/tmp/../x", os.fsencode(self.root / "missing")):
            with self.subTest(path=path):
                with self.assertRaises(IntegrityError):
                    local_digest(path, 3, 0, self.cancel)

    def test_digest_comparison_exact_and_case_insensitive(self):
        actual = hashlib.sha256(b"abc").hexdigest()
        self.assertIs(compare_digest(actual, actual), DigestComparison.MATCH)
        self.assertIs(compare_digest(actual, " \t" + actual.upper() + "\r\n"), DigestComparison.MATCH)
        self.assertIs(compare_digest(actual, "0" * 64), DigestComparison.MISMATCH)

    def test_digest_comparison_no_value_or_pending(self):
        actual = hashlib.sha256(b"abc").hexdigest()
        self.assertIs(compare_digest(actual, " "), DigestComparison.NO_REFERENCE)
        self.assertIs(compare_digest("", actual), DigestComparison.WAITING)
        self.assertIs(compare_digest("x" * 64, actual), DigestComparison.WAITING)

    def test_digest_comparison_strict_input(self):
        actual = hashlib.sha256(b"abc").hexdigest()
        for value in (actual[:-1], actual+"a", actual+"  file.txt", "１２" * 32,
                      actual[:32] + " " + actual[32:], "g" * 64):
            with self.subTest(value=value):
                self.assertIs(compare_digest(actual, value), DigestComparison.INVALID_REFERENCE)

    def test_descriptors_released_success_and_refusal(self):
        count = len(os.listdir("/proc/self/fd"))
        for _ in range(12):
            self.call()
            with self.assertRaises(IntegrityError):
                self.call(self.root)
        self.assertEqual(len(os.listdir("/proc/self/fd")), count)


if __name__ == "__main__":
    unittest.main()
