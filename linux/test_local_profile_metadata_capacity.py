"""Synthetic local profile metadata only; addresses never resolve or connect."""
import json
from pathlib import Path
import tempfile
import unittest

from local_profile_metadata import (
    Book, Entry, HistoryEntry, LIMIT, MetadataError, ProfileStore, RouteDraft, decode,
)


class FullProfileBookCapacity(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.path = Path(scope.name) / "metadata.json"
        self.store = ProfileStore(self.path)

    def test_full_legal_unicode_book_roundtrips_preserving_prior_on_refusal(self):
        earlier = Book((Entry("f" * 32, "Previously saved", True),))
        self.assertTrue(self.store.save(earlier))
        previous = self.path.read_bytes()

        # 253 valid DNS-label characters including separators, plus trailing dot.
        # Reserved .invalid suffix, only offline syntax validation.
        host = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 53, "invalid"]) + "."
        route = RouteDraft(host, 65535, 65535, 65535)
        entries = tuple(Entry(f"{i:032x}", "😀" * 64, False, route) for i in range(LIMIT))
        book = Book(entries, tuple(HistoryEntry(e.id, 253402300799999) for e in entries))
        self.assertEqual(len(host), 254)
        self.assertEqual(len(entries[0].name.encode("utf-8")), 256)
        self.assertEqual((len(book.entries), len(book.history)), (32, 32))
        expected = {
            "version": 3,
            "entries": [{"id": e.id, "name": e.name, "favorite": e.favorite, "route": e.route.encoded()}
                        for e in book.entries],
            "history": [{"profile_id": h.profile_id, "time": h.time} for h in book.history],
        }
        raw = (json.dumps(expected, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertGreater(len(raw), 16 * 1024)
        self.assertEqual(len(raw), 23305)
        try:
            result = self.store.save(book, expected=earlier)
        except MetadataError as exc:
            self.assertEqual(self.path.read_bytes(), previous)
            self.assertEqual(self.store.load(), earlier)
            self.fail(f"legal full book rejected before publication; prior preserved: {exc}")
        self.assertTrue(result)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.store.load(), book)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    @staticmethod
    def padded_empty_book(size):
        raw = b'{"version":1,"entries":[]}'
        return raw + b" " * (size - len(raw) - 1) + b"\n"

    def write_private(self, raw):
        self.path.write_bytes(raw)
        self.path.chmod(0o600)

    def test_valid_json_at_64k_is_readable(self):
        raw = self.padded_empty_book(65536)
        self.assertEqual(len(raw), 65536)
        self.write_private(raw)
        try:
            self.assertEqual(decode(raw), Book())
            self.assertEqual(self.store.load(), Book())
        except MetadataError as exc:
            self.assertEqual(self.path.read_bytes(), raw)
            self.fail(f"legal JSON at 64KiB boundary rejected: {exc}")
        self.assertEqual(self.path.read_bytes(), raw)

    def test_valid_json_one_byte_over_64k_refused_and_preserved(self):
        raw = self.padded_empty_book(65537)
        self.assertEqual(len(raw), 65537)
        self.write_private(raw)
        self.assertEqual(json.loads(raw), {"version": 1, "entries": []})
        before = self.path.stat()
        with self.assertRaises(MetadataError):
            decode(raw)
        with self.assertRaises(MetadataError):
            self.store.load()
        with self.assertRaises(MetadataError):
            self.store.save(Book())
        after = self.path.stat()
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        self.assertEqual(self.path.read_bytes(), raw)
