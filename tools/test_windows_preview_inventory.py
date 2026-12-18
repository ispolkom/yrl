import hashlib
from pathlib import Path
import tempfile
import unittest

import windows_preview_inventory as inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in inventory.REQUIRED:
            (self.root / name).write_bytes(f"synthetic fixture for {name}\n".encode())
        self.manifest = self.root / inventory.MANIFEST

    def test_round_trip(self):
        count, digest = inventory.create(self.root)
        self.assertEqual(count, len(inventory.REQUIRED))
        self.assertEqual(inventory.verify(self.root, digest), count)

    def test_changed_binary_does_not_pass(self):
        _, digest = inventory.create(self.root)
        (self.root / "Yrl.Client.dll").write_bytes(b"synthetic changed fixture")
        with self.assertRaisesRegex(ValueError, "payload SHA-256"):
            inventory.verify(self.root, digest)

    def test_unlisted_and_missing_names_do_not_pass(self):
        _, digest = inventory.create(self.root)
        extra = self.root / "extra.txt"
        extra.write_text("test data", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "file sets"):
            inventory.verify(self.root, digest)
        extra.unlink()
        (self.root / "Yrl.Client.runtimeconfig.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing required"):
            inventory.verify(self.root, digest)

    def test_manifest_digest_pin_cannot_be_derived_from_changed_input(self):
        _, digest = inventory.create(self.root)
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "differs from expected"):
            inventory.verify(self.root, digest)

    def test_attested_but_incomplete_inventory_still_does_not_pass(self):
        inventory.create(self.root)
        data = b"".join(line for line in self.manifest.read_bytes().splitlines(keepends=True)
                        if not line.endswith(b"  yrl_windows.dll\n"))
        self.manifest.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "file sets"):
            inventory.verify(self.root, hashlib.sha256(data).hexdigest())

    def test_exotic_and_case_colliding_names_are_rejected(self):
        prefix = "0" * 64 + "  "
        for suffix in ("NUL.txt", "a.dll:tag", "a.", "nested/a", "a b", "sha256sums", "é.txt"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                inventory.parse(f"{prefix}{suffix}\n".encode())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            inventory.parse(f"{prefix}a.dll\n{prefix}A.dll\n".encode())

    def test_parser_rejects_noncanonical_order_and_crlf(self):
        prefix = "0" * 64 + "  "
        with self.assertRaisesRegex(ValueError, "canonical"):
            inventory.parse(f"{prefix}z.dll\n{prefix}a.dll\n".encode())
        with self.assertRaises(ValueError):
            inventory.parse(f"{prefix}a.dll\r\n".encode())

    def test_nested_directory_is_rejected(self):
        (self.root / "nested").mkdir()
        with self.assertRaisesRegex(ValueError, "flat package"):
            inventory.create(self.root)

    def test_manifest_is_not_overwritten(self):
        inventory.create(self.root)
        before = self.manifest.read_bytes()
        with self.assertRaisesRegex(ValueError, "overwrite"):
            inventory.create(self.root)
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_links_do_not_pass(self):
        dest = self.root / "unlisted.txt"
        try:
            dest.symlink_to(self.root / "README.md")
        except OSError:
            self.skipTest("symlink creation unavailable")
        with self.assertRaisesRegex(ValueError, "links and reparse points"):
            inventory.create(self.root)


if __name__ == "__main__":
    unittest.main()
