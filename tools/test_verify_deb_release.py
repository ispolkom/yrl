"""Package input checks must also run when Python assertions are disabled."""
import copy
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from verify_deb_release import NAMES, digest, validate
from build_manifest import NAMED_ROLES


class DebReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        (self.root / "artifacts").mkdir()
        (self.root / "capabilities").mkdir()
        self.base = dict(git_commit="a" * 40, source_tree_clean=True, yrl_version="0.0.1",
                         target="x86_64-unknown-linux-gnu", target_os="linux", target_arch="x86_64",
                         rustc="rustc 1.96.0 (test)", cargo_lock_sha256="b" * 64,
                         compiled={"cargo_features": ["crypto-profiles"]}, build_class="preview")
        self.write()

    def write(self):
        import hashlib
        lines = []
        for name in NAMES:
            path = self.root / "artifacts" / name
            path.write_bytes(name.encode())
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            item = copy.deepcopy(self.base)
            item["component_role"] = NAMED_ROLES[name]
            item["artifact"] = {"name": name, "sha256": sha}
            (self.root / "capabilities" / f"{name}.json").write_text(json.dumps(item))
            lines.append(f"{sha}  {name}\n")
        (self.root / "SHA256SUMS").write_text("".join(lines))

    def test_valid_release_in_normal_and_optimized_python(self):
        for flag in ([], ["-O"]):
            result = subprocess.run([sys.executable, *flag, str(pathlib.Path(__file__).with_name("verify_deb_release.py")), str(self.root)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_role_rejected_in_both_modes(self):
        path = self.root / "capabilities" / "yrld.json"
        item = json.loads(path.read_text())
        item["component_role"] = "client"
        path.write_text(json.dumps(item))
        for flag in ([], ["-O"]):
            result = subprocess.run([sys.executable, *flag, str(pathlib.Path(__file__).with_name("verify_deb_release.py")), str(self.root)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("component role", result.stderr)

    def test_missing_and_duplicate_checksums_rejected(self):
        sums = self.root / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        for content in ("".join(lines[:-1]), "".join(lines + lines[:1])):
            sums.write_text(content)
            with self.assertRaisesRegex(ValueError, "checksum"):
                validate(self.root)

    def test_mixed_provenance_and_feature_closure_rejected(self):
        for field, value in (("git_commit", "c" * 40), ("target_arch", "aarch64"),
                             ("cargo_lock_sha256", "d" * 64), ("source_tree_clean", False),
                             ("compiled", {"cargo_features": []})):
            self.write()
            path = self.root / "capabilities" / "yrld.json"
            item = json.loads(path.read_text())
            item[field] = value
            path.write_text(json.dumps(item))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                validate(self.root)

    def test_artifact_digest_uses_bounded_reads(self):
        chunk = b"YRL synthetic release" * (64 * 1024)
        blob = chunk + b"\x00tail"

        class Bounded(io.BytesIO):
            def read(self, size=-1):
                if not 0 <= size <= 1024 * 1024:
                    raise AssertionError("digest did not bound its reader")
                return super().read(size)

        class Artifact:
            def open(self, mode):
                if mode != "rb":
                    raise AssertionError("digest must read binary")
                return Bounded(blob)

            def read_bytes(self):
                raise AssertionError("digest tried to read entire artifact")

        self.assertEqual(digest(Artifact()), hashlib.sha256(blob).hexdigest())

    def test_artifact_tampering_rejected(self):
        (self.root / "artifacts" / "yrld").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            validate(self.root)

    def test_invalid_base_fields_rejected(self):
        for field, value in (("source_tree_clean", False), ("git_commit", "invalid"),
                             ("cargo_lock_sha256", "invalid"), ("target", "other"),
                             ("rustc", "rustc 1.95"), ("compiled", {"cargo_features": ["a", "a"]})):
            self.base[field] = value
            self.write()
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(self.root)
            # Reconstruct the baseline for the next mutation.
            self.base = dict(git_commit="a" * 40, source_tree_clean=True, yrl_version="0.0.1",
                             target="x86_64-unknown-linux-gnu", target_os="linux", target_arch="x86_64",
                             rustc="rustc 1.96.0 (test)", cargo_lock_sha256="b" * 64,
                             compiled={"cargo_features": ["crypto-profiles"]}, build_class="preview")


if __name__ == "__main__":
    unittest.main()
