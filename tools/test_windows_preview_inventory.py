import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest import mock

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

    def staging_parent(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return Path(temp.name)

    def test_verified_copy_is_new_and_executable_is_not_launched(self):
        parent = self.staging_parent()
        # The fixture .exe is deliberately not a program.
        count, digest = inventory.create(self.root)
        prior = (self.root / "Yrl.Client.exe").read_bytes()
        first = inventory.stage(self.root, parent, digest)
        second = inventory.stage(self.root, parent, digest)
        self.assertNotEqual(first, second)
        self.assertEqual(inventory.verify(first, digest), count)
        self.assertEqual(inventory.verify(second, digest), count)
        self.assertEqual((self.root / "Yrl.Client.exe").read_bytes(), prior)

    def test_stage_refuses_wrong_pin_before_creating_directory(self):
        parent = self.staging_parent()
        _, digest = inventory.create(self.root)
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        with self.assertRaisesRegex(ValueError, "differs from expected"):
            inventory.stage(self.root, parent, wrong)
        self.assertEqual(list(parent.iterdir()), [])

    def test_stage_refuses_parent_inside_source(self):
        _, digest = inventory.create(self.root)
        with self.assertRaisesRegex(ValueError, "outside the source"):
            inventory.stage(self.root, self.root, digest)
        self.assertEqual(inventory.verify(self.root, digest), len(inventory.REQUIRED))

    def test_failed_copy_is_not_left_as_a_verified_stage(self):
        parent = self.staging_parent()
        _, digest = inventory.create(self.root)
        copy = inventory.shutil.copyfileobj
        def corrupt(source, target, length):
            copy(source, target, length)
            if Path(target.name).name == "Yrl.Client.dll":
                target.write(b"synthetic damaged copy")
        with mock.patch.object(inventory.shutil, "copyfileobj", side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, "payload SHA-256"):
                inventory.stage(self.root, parent, digest)
        self.assertEqual(list(parent.iterdir()), [])
        self.assertEqual(inventory.verify(self.root, digest), len(inventory.REQUIRED))


if __name__ == "__main__":
    unittest.main()
