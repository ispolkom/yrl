"""Private temporary Git repositories only; no real client or server checks."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import run_local_regression as runner


class SourceIdentityTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "--quiet")
        (self.repo / "fixture").write_text("first\n")
        self.git("add", "fixture")
        self.git("commit", "-m", "fixture")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                        *args], check=True, capture_output=True, text=True).stdout.strip()

    def test_exact_unchanged(self):
        initial = runner.source_identity(self.repo)
        self.assertTrue(initial["clean"])
        self.assertEqual(runner.final_source_evidence(self.repo, initial), (initial, True, None))

    def test_clean_new_head_invalidates(self):
        initial = runner.source_identity(self.repo)
        self.git("commit", "--allow-empty", "-m", "changed")
        final, valid, reason = runner.final_source_evidence(self.repo, initial)
        self.assertFalse(valid)
        self.assertTrue(final["clean"])
        self.assertNotEqual(final["head"], initial["head"])
        self.assertIn("source changed", reason)

    def test_dirty_and_missing_git(self):
        initial = runner.source_identity(self.repo)
        (self.repo / "fixture").write_text("changed")
        self.assertFalse(runner.final_source_evidence(self.repo, initial)[1])
        self.assertFalse(runner.final_source_evidence(self.root, initial)[1])

    def test_nested_export_is_not_its_enclosing_repo(self):
        nested = self.repo / "export"
        nested.mkdir()
        with self.assertRaisesRegex(ValueError, "root does not match"):
            runner.source_identity(nested)

    def test_main_invalidates_even_subset_pass(self):
        out = self.root / "evidence"
        def synthetic(name, selected, *args):
            if selected:
                (self.repo / "fixture").write_text("changed during check")
            return {"id":name, "status":"PASS" if selected else "SKIP"}
        with patch.object(runner, "ROOT", self.repo), patch.object(runner, "run_step", side_effect=synthetic), \
             patch("sys.argv", ["runner", "--output", str(out), "--only", "windows-abi", "--subset-exit"]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.main(), 3)
        data = json.loads((out / "result.json").read_text())
        self.assertEqual(data["overall"], "INVALIDATED")
        self.assertFalse(data["evidence_valid"])
        self.assertIsNone(data["candidate"])
        self.assertFalse(data["source_after"]["clean"])
        self.assertEqual(data["counts"]["PASS"], 1)

    def test_main_without_git_diagnostic(self):
        with patch.object(runner, "ROOT", self.root), \
             patch("sys.argv", ["runner", "--output", str(self.repo.parent / "unused")]), \
             contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as exc:
                runner.main()
        self.assertEqual(exc.exception.code, 2)
        self.assertIn("Git history or checkout unavailable", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

if __name__ == "__main__":
    unittest.main()
