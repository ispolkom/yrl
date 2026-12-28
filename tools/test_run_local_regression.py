"""Pure result-accounting checks; do not execute any test stage."""
import unittest
from pathlib import Path
from unittest.mock import patch
from run_local_regression import classify_unittest, classify_smoke, classify_dotnet_smoke, run_step, STEPS

class RegressionAccountingTests(unittest.TestCase):
    def test_success_and_empty(self):
        self.assertEqual(classify_unittest("Ran 3 tests in 0.1s\n\nOK\n", 0), "PASS")
        self.assertEqual(classify_unittest("Ran 0 tests in 0.0s\n\nOK\n", 0), "FAIL")
        self.assertEqual(classify_unittest("OK\n", 0), "FAIL")

    def test_nonzero_and_skipped(self):
        self.assertEqual(classify_unittest("Ran 1 test in 0.0s\n\nOK\n", 1), "FAIL")
        self.assertEqual(classify_unittest("Ran 2 tests in 0.0s\n\nOK (skipped=1)\n", 0), "PARTIAL")

    def test_native_and_unselected_do_not_run(self):
        with patch("run_local_regression.subprocess.run") as run:
            for name in STEPS:
                if not STEPS[name][1]:
                    self.assertEqual(run_step(name, True, Path("."), 1)["status"], "SKIP")
            self.assertEqual(run_step("linux-models", False, Path("."), 1)["status"], "SKIP")
            run.assert_not_called()

    def test_smoke_requires_exact_marker(self):
        self.assertEqual(classify_smoke("ANDROID_REMOTE_NAME_PASS=20\n", 0, "RemoteFileName"), "PASS")
        for bad in ("", "ANDROID_REMOTE_NAME_PASS=19", "ANDROID_REMOTE_NAME_PASS=20\nANDROID_REMOTE_NAME_PASS=20"):
            self.assertEqual(classify_smoke(bad, 0, "RemoteFileName"), "FAIL")
        self.assertEqual(classify_smoke("ANDROID_REMOTE_NAME_PASS=20", 1, "RemoteFileName"), "FAIL")

    def test_smoke_distinct_labels(self):
        valid = "\n".join(f"PASS case {i}" for i in range(6))
        self.assertEqual(classify_smoke(valid, 0, "TerminalFeedback"), "PASS")
        self.assertEqual(classify_smoke("PASS duplicate\n" * 6, 0, "TerminalFeedback"), "FAIL")

    def test_missing_explicit_kotlin_compiler_blocked(self):
        with patch("run_local_regression.kotlin_commands", return_value=[]), patch("run_local_regression.subprocess.run") as run:
            self.assertEqual(run_step("android-jvm", True, Path("."), 1, Path("/nonexistent"))["status"], "BLOCKED")
            run.assert_not_called()

    def test_dotnet_marker_must_have_exact_count(self):
        for text, rc, expected in (("DIRECTORY_SNAPSHOT_PASS=78", 0, "PASS"),
            ("DIRECTORY_SNAPSHOT_PASS=77", 0, "FAIL"), ("", 0, "FAIL"),
            ("DIRECTORY_SNAPSHOT_PASS=78", 1, "FAIL"),
            ("DIRECTORY_SNAPSHOT_PASS=78\nDIRECTORY_SNAPSHOT_PASS=78", 0, "FAIL")):
            self.assertEqual(classify_dotnet_smoke(text, rc, "RemoteDirectorySnapshot"), expected)

    def test_new_offline_local_file_models_require_exact_markers(self):
        self.assertEqual(classify_smoke("ANDROID_LOCAL_DOCUMENT_STATE_PASS=47", 0, "LocalDocumentState"), "PASS")
        self.assertEqual(classify_smoke("ANDROID_LOCAL_DOCUMENT_STATE_PASS=21", 0, "LocalDocumentState"), "FAIL")
        self.assertEqual(classify_dotnet_smoke("LOCAL_COPY_QUEUE_PASS=14", 0, "LocalCopyQueue"), "PASS")
        self.assertEqual(classify_dotnet_smoke("LOCAL_COPY_QUEUE_PASS=9", 0, "LocalCopyQueue"), "FAIL")
        self.assertEqual(classify_dotnet_smoke("LOCAL_COPY_QUEUE_PASS=8", 0, "LocalCopyQueue"), "FAIL")
        self.assertEqual(classify_dotnet_smoke("LOCAL_COPY_QUEUE_PASS=9", 1, "LocalCopyQueue"), "FAIL")

    def test_missing_explicit_dotnet_sdk_blocked(self):
        with patch("run_local_regression.shutil.disk_usage") as usage, patch("run_local_regression.dotnet_commands", return_value=[]), patch("run_local_regression.subprocess.run") as run:
            usage.return_value.free = 1024
            self.assertEqual(run_step("windows-gui-models", True, Path("."), 1, dotnet_sdk=Path("/nonexistent"))["status"], "BLOCKED")
            run.assert_not_called()

    def test_linux_runs_both_locales_and_modes_with_recorded_environment(self):
        import tempfile
        from types import SimpleNamespace
        from run_local_regression import LINUX_MATRIX
        seen=[]
        def fake(cmd, **kwargs):
            seen.append((kwargs["env"]["LC_ALL"], "-O" in cmd))
            self.assertEqual(kwargs["env"]["LANG"], kwargs["env"]["LC_ALL"])
            kwargs["stdout"].write(b"Ran 1 test in 0.1s\n\nOK\n")
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as output, patch("run_local_regression.subprocess.run", side_effect=fake):
            row=run_step("linux-models", True, Path(output), 1)
        self.assertEqual(tuple(seen), LINUX_MATRIX)
        self.assertEqual(row["status"], "PASS")
        self.assertEqual([(c["locale"],c["optimized"]) for c in row["commands"]], seen)
        self.assertEqual(len(row["commands"]),4)

    def test_complete_tools_suite_runs_both_modes_and_propagates_failure(self):
        import tempfile
        from types import SimpleNamespace
        seen=[]
        def fake(cmd, **kwargs):
            seen.append(cmd)
            status=1 if "-O" in cmd else 0
            kwargs["stdout"].write(b"Ran 5 tests in 0.1s\n\nFAILED (failures=1)\n" if status else b"Ran 5 tests in 0.1s\n\nOK\n")
            return SimpleNamespace(returncode=status)
        with tempfile.TemporaryDirectory() as output, patch("run_local_regression.subprocess.run", side_effect=fake):
            row=run_step("python-tools", True, Path(output), 1)
        self.assertEqual(len(seen),2)
        self.assertEqual(["-O" in cmd for cmd in seen],[False,True])
        self.assertTrue(all(cmd[-4:]==["unittest","discover","-s","tools"] for cmd in seen))
        self.assertEqual([c["returncode"] for c in row["commands"]],[0,1])
        self.assertEqual([c["optimized"] for c in row["commands"]],[False,True])
        self.assertEqual(row["status"],"FAIL")

    def test_low_disk_blocks_before_process(self):
        with patch("run_local_regression.shutil.disk_usage") as usage, patch("run_local_regression.subprocess.run") as run:
            usage.return_value.free = 0
            self.assertEqual(run_step("linux-models", True, Path("."), 1)["status"], "BLOCKED")
            run.assert_not_called()


    def test_kotlin_inventory_enrolls_exact_extra_sources_and_entrypoints(self):
        from run_local_regression import KOTLIN_SMOKES, kotlin_commands
        with patch("run_local_regression.shutil.which", return_value="/mock/java"), patch("pathlib.Path.is_file", return_value=True):
            commands = kotlin_commands(Path("/mock/lib"), Path("/mock/output"))
        self.assertEqual(len(KOTLIN_SMOKES), 20)
        self.assertEqual(KOTLIN_SMOKES["VerifiedDownloadGate"], ("ANDROID_VERIFIED_DOWNLOAD_GATE_PASS", 31))
        self.assertEqual(len(commands), 24, "expected compiler + 23 JVM tests")
        from run_local_regression import KOTLIN_TESTS
        self.assertEqual(len(KOTLIN_TESTS), 23)
        source_paths = [entry[0] for entry in KOTLIN_TESTS.values()]
        entrypoints = [entry[1] for entry in KOTLIN_TESTS.values()]
        self.assertEqual(len(set(source_paths)), 23)
        self.assertEqual(len(set(entrypoints)), 23)
        self.assertEqual(list(KOTLIN_TESTS)[:20], list(KOTLIN_SMOKES))
        self.assertEqual(source_paths[:20], ["android/tests/" + name + "Smoke.kt" for name in KOTLIN_SMOKES])
        self.assertEqual(source_paths[-3:], ["android/tests/Sol2DigestSnapshotRegression.kt", "android/tests/Sol2DetachedDigestRegression.kt", "android/tests/Sol2ReadbackFailureRegression.kt"])
        self.assertEqual(entrypoints[-3:], ["org.yrl.android.Sol2DigestSnapshotRegressionKt", "org.yrl.android.Sol2DetachedDigestRegressionKt", "org.yrl.android.Sol2ReadbackFailureRegressionKt"])
        source_args = [arg for arg in commands[0] if arg.endswith(".kt")]
        self.assertEqual(source_args, ["android/app/src/main/java/org/yrl/android/" + name + ".kt" for name in KOTLIN_SMOKES] + source_paths)
        self.assertEqual(len(set(source_args)), 43)
        self.assertEqual([cmd[-1] for cmd in commands[1:]], entrypoints)

    def test_kotlin_extras_require_exact_marker_count_and_exit(self):
        for name, marker, count in (("Sol2DigestSnapshotRegression", "SOL2_DIGEST_SNAPSHOT_PASS", 13),
                                   ("Sol2DetachedDigestRegression", "SOL2_DETACHED_DIGEST_PASS", 24),
                                   ("Sol2ReadbackFailureRegression", "SOL2_READBACK_FAILURE_PASS", 30)):
            with self.subTest(name=name):
                valid = f"{marker}={count}"
                try:
                    status = classify_smoke(valid, 0, name)
                except KeyError:
                    self.fail(f"extra regression not enrolled: {name}")
                self.assertEqual(status, "PASS")
                for bad, rc in (("", 0), (f"{marker}={count-1}", 0), (valid+"\n"+valid, 0),
                                (valid+"\n"+f"{marker}={count+1}", 0), (valid, 1)):
                    self.assertEqual(classify_smoke(bad, rc, name), "FAIL")

    def test_kotlin_accounting_runs_all_rows_and_propagates_final_conflict(self):
        import tempfile
        from types import SimpleNamespace
        from run_local_regression import KOTLIN_SMOKES
        # Construct independent expected logs, not from the new inventory.
        expected = [("org.yrl.android."+name+"SmokeKt", marker, count)
                    for name, (marker, count) in KOTLIN_SMOKES.items()]
        expected += [("org.yrl.android.Sol2DigestSnapshotRegressionKt", "SOL2_DIGEST_SNAPSHOT_PASS", 13),
                     ("org.yrl.android.Sol2DetachedDigestRegressionKt", "SOL2_DETACHED_DIGEST_PASS", 24),
                     ("org.yrl.android.Sol2ReadbackFailureRegressionKt", "SOL2_READBACK_FAILURE_PASS", 30)]
        for conflict in (False, True):
            seen = []
            def fake(cmd, **kwargs):
                if not seen:
                    self.assertIn("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", cmd)
                    seen.append("compile")
                else:
                    entrypoint, marker, count = expected[len(seen)-1]
                    self.assertEqual(cmd[-1], entrypoint)
                    seen.append(entrypoint)
                    content = f"{marker}={count}\n" if marker else "".join(f"PASS case {i}\n" for i in range(count))
                    if conflict and entrypoint == expected[-1][0]:
                        content += f"{marker}={count+1}\n"
                    kwargs["stdout"].write(content.encode())
                return SimpleNamespace(returncode=0)
            with tempfile.TemporaryDirectory() as output, patch("run_local_regression.shutil.which", return_value="/mock/java"), patch("pathlib.Path.is_file", return_value=True), patch("run_local_regression.subprocess.run", side_effect=fake):
                row=run_step("android-jvm", True, Path(output), 1, Path("/mock/lib"))
            self.assertEqual(seen, ["compile"] + [entry[0] for entry in expected])
            self.assertEqual(len(row["commands"]), 24)
            self.assertEqual(row["commands"][-1]["status"], "FAIL" if conflict else "PASS")
            self.assertEqual(row["status"], "FAIL" if conflict else "PASS")


if __name__ == "__main__":
    unittest.main()
