import struct
import unittest
from dataclasses import replace
from remote_catalog import CatalogError, EntryKind, MAX_PATH, MAX_RESULT, RemoteCatalog, display_bytes


def record(name, kind=0):
    return struct.pack("<BQqHH", kind, 7, -2, 0o600, len(name)) + name


def snapshot(path, *entries):
    return struct.pack("<4sHH", b"YDL1", len(path), len(entries)) + path + b"".join(entries)


class CatalogTest(unittest.TestCase):
    def test_existing_rust_and_windows_golden(self):
        data = bytes.fromhex("59444c31070002002f686f6d652ff0"
                             "000700000000000000feffffffffffffff8001020061ff"
                             "000700000000000000feffffffffffffff8001020061fe")
        rows = RemoteCatalog.decode(data)
        first = rows.entries[0]
        self.assertEqual((first.kind, first.size, first.modified, first.mode), (EntryKind.FILE, 7, -2, 0o600))
        self.assertEqual(rows.path, r"/home/\xF0")
        self.assertEqual((first.name, rows.entries[1].name), (r"a\xFF", r"a\xFE"))
        self.assertEqual(rows.child(first), b"/home/\xf0/a\xff")
        self.assertEqual(rows.parent(), b"/home")

    def test_long_unicode_and_controls(self):
        name = "я" * 117 + "_конец.dat"
        rows = RemoteCatalog.decode(snapshot(b"/", record(name.encode(), kind=1)))
        self.assertEqual(rows.entries[0].name, name)
        self.assertEqual(rows.child(rows.entries[0]), b"/" + name.encode())
        self.assertEqual(rows.parent(), b"/")
        self.assertEqual(display_bytes("имя\u202e\n\\😀".encode()), r"имя\u{202E}\u{A}\\😀")
        self.assertNotEqual(display_bytes(b"\xff"), display_bytes(br"\xFF"))

    def test_over_limit_path_and_foreign_row(self):
        rows = RemoteCatalog.decode(snapshot(b"/" + b"x" * (MAX_PATH - 1), record(b"y")))
        for entry in (rows.entries[0], replace(rows.entries[0])):
            with self.assertRaises(CatalogError):
                rows.child(entry)
        local = RemoteCatalog.decode(snapshot(b"/", record(b"y")))
        with self.assertRaises(CatalogError):
            local.child(rows.entries[0])

    def test_reject_invalid_or_partial(self):
        good = snapshot(b"/", record(b"x"), record(b"y"))
        invalid = [good[:n] for n in range(len(good))] + [
            good + b"x", snapshot(b"home"), snapshot(b"/a\0b"), b"\0" * (MAX_RESULT + 1),
            snapshot(b"/", record(b"x", 4)), snapshot(b"/", record(b"x"), record(b"x")),
            snapshot(b"/", *(record(str(i).encode()) for i in range(513))),
        ] + [snapshot(b"/", record(n)) for n in (b"", b".", b"..", b"a/b", b"a\0b", b"a"*1025)]
        for idx, data in enumerate(invalid):
            with self.subTest(case=idx), self.assertRaises(CatalogError):
                RemoteCatalog.decode(data)
        self.assertEqual(RemoteCatalog.decode(snapshot(b"/")).entries, ())
