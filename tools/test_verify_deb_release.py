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

from verify_deb_release import MAX_METADATA_BYTES, NAMES, digest, validate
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

    def test_consistent_lab_feature_rejected_before_packaging(self):
        # All six manifests agree: provenance matching alone must not pass it.
        self.base["compiled"]["cargo_features"].append("lab-local-prepare")
        self.write()
        verifier = pathlib.Path(__file__).with_name("verify_deb_release.py")
        for flag in ([], ["-O"]):
            with self.subTest(flag=flag):
                result = subprocess.run(
                    [sys.executable, *flag, str(verifier), str(self.root)],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("lab-only Cargo features in server package: lab-local-prepare", result.stderr)

        packager = verifier.parents[1] / "deploy" / "build-deb-preview.sh"
        output = self.root / "must-not-exist"
        result = subprocess.run(
            ["bash", str(packager), str(output), str(self.root)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("lab-only Cargo features in server package: lab-local-prepare", result.stderr)
        self.assertFalse(output.exists())

    def test_all_separate_preview_features_refused_by_standard_packager(self):
        verifier = pathlib.Path(__file__).with_name("verify_deb_release.py")
        packager = verifier.parents[1] / "deploy" / "build-deb-preview.sh"
        for feature in ("lab-local-prepare", "lab-installed-audit",
                        "managed-start-probe", "activation-bootstrap"):
            self.base["compiled"]["cargo_features"] = ["crypto-profiles", feature]
            self.write()
            for flag in ([], ["-O"]):
                with self.subTest(feature=feature, flag=flag):
                    result = subprocess.run(
                        [sys.executable, *flag, str(verifier), str(self.root)],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(feature, result.stderr)
            output = self.root / ("must-not-exist-" + feature)
            result = subprocess.run(
                ["bash", str(packager), str(output), str(self.root)],
                capture_output=True, text=True,
            )
            with self.subTest(feature=feature):
                self.assertEqual(result.returncode, 1)
                self.assertIn("lab-only Cargo features in server package", result.stderr)
                self.assertIn(feature, result.stderr)
                self.assertFalse(output.exists())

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

    def test_metadata_shape_errors_are_clean_refusals(self):
        path = self.root / "capabilities" / "yrld.json"
        verifier = pathlib.Path(__file__).with_name("verify_deb_release.py")
        original = json.loads(path.read_text())
        for content in ("[]", json.dumps({**original, "compiled": []}),
                        json.dumps({**original, "yrl_version": None}),
                        json.dumps({**original, "source_tree_clean": 1}),
                        json.dumps(original) + " " * MAX_METADATA_BYTES):
            path.write_text(content)
            result = subprocess.run([sys.executable, "-B", str(verifier), str(self.root)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("FAIL:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_duplicate_manifest_fields_refused(self):
        path = self.root / "capabilities" / "yrld.json"
        original = path.read_text()
        path.write_text(original[:-1] + ', "build_class": "preview"}')
        with self.assertRaisesRegex(ValueError, "duplicate manifest field"):
            validate(self.root)

    def test_metadata_symlink_refused(self):
        path = self.root / "capabilities" / "yrld.json"
        copied = self.root / "fixture.json"
        path.rename(copied)
        path.symlink_to(copied)
        with self.assertRaisesRegex(ValueError, "invalid metadata file"):
            validate(self.root)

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
