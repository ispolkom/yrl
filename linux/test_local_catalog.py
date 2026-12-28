import os
from pathlib import Path
import tempfile
import unittest

from local_catalog import read_local_catalog
from remote_catalog import CatalogError, EntryKind, MAX_ROWS


class LocalCatalogTests(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.root = Path(scope.name)
        self.raw = os.fsencode(self.root)

    def test_lists_directories_first_and_preserves_filename_bytes(self):
        (self.root / "Архив").mkdir()
        (self.root / "Документ").write_bytes(b"fixture")
        with open(self.raw + b"/a\xff", "wb") as file:
            file.write(b"more")
        listing = read_local_catalog(self.raw)
        archive, raw, document = listing.entries
        self.assertEqual((archive.kind, archive.name), (EntryKind.DIRECTORY, "Архив"))
        self.assertEqual((raw.raw_name, raw.name, raw.size), (b"a\xff", r"a\xFF", 4))
        self.assertEqual((document.kind, document.name, document.size), (EntryKind.FILE, "Документ", 7))
        self.assertEqual(listing.child(archive), self.raw + "/Архив".encode())

    def test_symlinks_and_special_files_are_only_metadata(self):
        (self.root / "dir").mkdir()
        (self.root / "shortcut").symlink_to("dir")
        (self.root / "dangling").symlink_to("missing")
        os.mkfifo(self.root / "fifo")
        kinds = {row.name: row.kind for row in read_local_catalog(self.raw).entries}
        self.assertEqual(kinds["shortcut"], EntryKind.SYMLINK)
        self.assertEqual(kinds["dangling"], EntryKind.SYMLINK)
        self.assertEqual(kinds["fifo"], EntryKind.OTHER)
        (self.root / "dir" / "inside").mkdir()
        for path in (b"/shortcut", b"/shortcut/inside"):
            with self.subTest(path=path), self.assertRaisesRegex(CatalogError, "not available"):
                read_local_catalog(self.raw + path)

    def test_exact_row_limit_and_overflow_do_not_leak_descriptors(self):
        for number in range(MAX_ROWS):
            (self.root / str(number)).touch()
        self.assertEqual(len(read_local_catalog(self.raw).entries), MAX_ROWS)
        (self.root / "overflow").touch()
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(3):
            with self.assertRaisesRegex(CatalogError, "preview limit"):
                read_local_catalog(self.raw)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_rejects_ambiguous_paths_and_redacts_missing_path(self):
        for path in (b"", b"relative", self.raw+b"//x", self.raw+b"/./x", self.raw+b"/../x",
                     self.raw+b"/\x00x", b"/"+b"x"*4096):
            with self.subTest(path=path[:80]), self.assertRaisesRegex(CatalogError, "invalid"):
                read_local_catalog(path)
        with self.assertRaises(CatalogError) as failure:
            read_local_catalog(self.raw+b"/synthetic-private-name")
        self.assertNotIn("synthetic-private-name", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
