"""Filesystem-only checks for the preview build source guard."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

GUARD = Path(__file__).with_name("release-source-guard.sh")
if not GUARD.is_file():
    GUARD = Path(__file__).resolve().parents[1] / "deploy" / "release-source-guard.sh"


class GuardTests(unittest.TestCase):
    def shell(self, expected=""):
        return subprocess.run(
            ["bash", "-c", 'source "$1"; release_source_guard "$2" "$3"',
             "guard-test", str(GUARD), str(self.root), expected],
            text=True, capture_output=True,
        )

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.root), "-c", "user.name=Fixture",
             "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
             *args], text=True,
        ).strip()

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.git("init", "--quiet")
        (self.root / "source.txt").write_text("synthetic source\n")
        (self.root / ".gitignore").write_text("out/\n")
        self.git("add", "source.txt", ".gitignore")
        self.git("commit", "--quiet", "-m", "fixture")
        self.source_commit = self.git("rev-parse", "HEAD")

    def test_clean_checkout_and_ignored_output(self):
        out = self.root / "out"
        out.mkdir()
        (out / "artifact").write_bytes(b"fixture")
        result = self.shell(self.source_commit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), self.source_commit)

    def test_staged_unstaged_and_untracked_rejected(self):
        paths = self.root / "source.txt", self.root / "untracked.txt"
        paths[0].write_text("modified\n")
        self.assertIn("clean source checkout", self.shell().stderr)
        self.git("add", "source.txt")
        self.assertNotEqual(self.shell().returncode, 0)
        self.git("restore", "--source=HEAD", "--staged", "--worktree", "source.txt")
        paths[1].write_text("untracked\n")
        result = self.shell()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(paths[1].name, result.stderr)

    def test_changed_commit_rejected_even_when_clean(self):
        self.git("commit", "--quiet", "--allow-empty", "-m", "next fixture")
        result = self.shell(self.source_commit)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("commit changed", result.stderr)

    def fixture_builder(self):
        official = GUARD.with_name("build-release.sh")
        deploy = self.root / "deploy"
        deploy.mkdir()
        (deploy / official.name).write_bytes(official.read_bytes())
        (deploy / GUARD.name).write_bytes(GUARD.read_bytes())
        self.git("add", "deploy")
        self.git("commit", "--quiet", "-m", "synthetic builder fixture")
        tools = tempfile.TemporaryDirectory()
        self.addCleanup(tools.cleanup)
        fake = Path(tools.name)
        for name, body in {
            "rustc": "printf '%s\n' 'rustc 1.96.0 (fixture)'",
            "cargo": "printf '%s\n' 'fixture changed during build' > source.txt",
        }.items():
            tool = fake / name
            tool.write_text("#!/bin/sh\n" + body + "\n")
            tool.chmod(0o700)
        return deploy / official.name, fake

    def invoke_builder(self, script, fake):
        env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ["PATH"])
        env.pop("YRL_BUILD_TARGET_DIR", None)
        out = fake / "out"
        return out, subprocess.run(["bash", str(script), str(out), "legacy"], env=env,
                                   text=True, capture_output=True)

    def test_builder_refuses_dirty_source_before_artifact_directory(self):
        script, fake = self.fixture_builder()
        source = self.root / "source.txt"
        source.write_text("already dirty\n")
        out, result = self.invoke_builder(script, fake)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean source checkout", result.stderr)
        self.assertEqual(source.read_text(), "already dirty\n")
        self.assertFalse(out.exists())

    def test_builder_stops_on_observed_drift_after_cargo(self):
        script, fake = self.fixture_builder()
        out, result = self.invoke_builder(script, fake)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean source checkout", result.stderr)
        self.assertIn("changed during build", (self.root / "source.txt").read_text())
        self.assertFalse((out / "artifacts").exists())

    def test_guard_does_not_refresh_git_index(self):
        path = self.root / "source.txt"
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        index = self.root / ".git/index"
        original = index.read_bytes(), index.stat().st_mtime_ns
        self.assertEqual(self.shell().returncode, 0)
        self.assertEqual((index.read_bytes(), index.stat().st_mtime_ns), original)


if __name__ == "__main__":
    unittest.main()
