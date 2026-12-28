import argparse
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sample_yrl_resources import parse_smaps, parse_stat, process_spec, snapshot

PID = 321
START = 4002
MEMORY = ("Rss: 400 kB\nPss: 310 kB\n"
          "Private_Dirty: 120 kB\nAnonymous: 110 kB\n"
          "Shared_Clean: 99 kB\n")


def stat(start=START, user=17, system=22, threads=3):
    fields = ["S"] + ["0"] * 19
    fields[11], fields[12], fields[17], fields[19] = map(str, (user, system, threads, start))
    return f"{PID} (fixture private marker) extra)) " + " ".join(fields)


class SampleTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.proc = self.root / str(PID)
        self.proc.mkdir()
        (self.proc / "stat").write_text(stat())
        (self.proc / "smaps_rollup").write_text(MEMORY)
        (self.proc / "fd").mkdir()
        for number in ("0", "3", "10"):
            (self.proc / "fd" / number).symlink_to(self.root / "nonexistent")

    def test_exact_metrics_and_no_process_name(self):
        got = snapshot(self.root, "audit", PID, START)
        self.assertEqual(got["status"], "ok")
        self.assertEqual((got["user_ticks"], got["system_ticks"]), (17, 22))
        self.assertEqual([got[x] for x in ("rss_kib", "pss_kib", "private_dirty_kib", "anonymous_kib")],
                         [400, 310, 120, 110])
        self.assertEqual(got["cpu_ticks_per_second"], os.sysconf("SC_CLK_TCK"))
        self.assertLessEqual(got["monotonic_begin_ns"], got["monotonic_end_ns"])
        self.assertNotIn("private marker", repr(got))
        self.assertEqual((got["threads_begin"], got["threads_end"], got["fd_count"]), (3, 3, 3))
        self.assertNotIn("nonexistent", repr(got))

    def test_reused_pid_does_not_read_smaps_or_report_zero(self):
        with patch.object(Path, "read_text", return_value=stat()) as reads:
            ret = snapshot(self.root, "audit", PID, START + 1)
        self.assertEqual(ret["status"], "unreadable-or-stale")
        self.assertNotIn("pss_kib", ret)
        self.assertEqual(reads.call_count, 1)

    def test_process_disappears_or_changes_during_sample(self):
        for effect in (FileNotFoundError(), stat(START + 1), stat(user=1)):
            with self.subTest(effect=type(effect)):
                with patch.object(Path, "read_text", side_effect=[stat(), MEMORY, effect]):
                    got = snapshot(self.root, "audit", PID, START)
                self.assertNotEqual(got["status"], "ok")
                self.assertNotIn("user_ticks", got)

    def test_permission_denied_not_a_success(self):
        with patch.object(Path, "read_text", side_effect=[stat(), PermissionError()]):
            ret = snapshot(self.root, "audit", PID, START)
        self.assertEqual(ret["status"], "permission-denied")

    def test_malformed_counters_and_identity_rejected(self):
        for invalid in ("", MEMORY.replace("110", "-1"), MEMORY.replace("kB", "MB"),
                        MEMORY + "Rss: 400 kB\n"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    parse_smaps(invalid)
        with self.assertRaises(ValueError):
            parse_stat(stat(), PID + 1)

    def test_threads_can_change_during_sampling(self):
        with patch.object(Path, "read_text", side_effect=[stat(threads=3), MEMORY, stat(threads=2)]):
            got = snapshot(self.root, "audit", PID, START)
        self.assertEqual(got["status"], "ok")
        self.assertEqual((got["threads_begin"], got["threads_end"], got["fd_count"]), (3, 2, 3))

    def test_invalid_thread_count(self):
        for threads in (0, -1):
            with self.assertRaises(ValueError):
                parse_stat(stat(threads=threads), PID)

    def test_fd_count_unavailable_is_not_zero(self):
        with patch("sample_yrl_resources.os.scandir", side_effect=PermissionError()):
            result = snapshot(self.root, "audit", PID, START)
        self.assertEqual(result["status"], "permission-denied")
        self.assertNotIn("fd_count", result)

    def test_process_spec_shape(self):
        self.assertEqual(process_spec("audit:321:4002"), ("audit", 321, 4002))
        with self.assertRaises(argparse.ArgumentTypeError) as err:
            process_spec("audit:321:0")
        self.assertIn("role:PID:start_ticks", str(err.exception))


if __name__ == "__main__":
    unittest.main()
