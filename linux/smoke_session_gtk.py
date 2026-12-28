"""Actual GTK-to-helper and synthetic lifetime smoke tests, offline only."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from yrl_desktop import Desktop, GLib, Phase


class SessionGtkSmoke(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.app = None

    def begin(self, binary):
        self.app = Desktop(worker_detector=lambda: binary)
        self.assertTrue(self.app.register())
        self.app.activate()
        self.addCleanup(self.destroy)
        host, tcp, udp, spa, gate, executor = self.app.profile_fields
        for field, text in ((host, "node.example"), (tcp, "2222"),
                            (gate, "01" * 32), (executor, "02" * 32),
                            (self.app.account, "fixture"),
                            (self.app.password, "synthetic-password"),
                            (self.app.identity, str(self.directory / "missing"))):
            field.set_text(text)
        self.app.sign_in.emit("clicked")
        self.assertEqual(self.app.password.get_text(), "")
        self.assertIs(self.app.session.phase, Phase.AUTHENTICATING)
        self.assertFalse(self.app.sign_in.get_sensitive())

    def destroy(self):
        if self.app.window is not None:
            self.app.window.destroy()
        self.until(lambda: self.app.session.phase is Phase.IDLE)

    def until(self, condition):
        context = GLib.MainContext.default()
        deadline = time.monotonic() + 6
        while not condition() and time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            time.sleep(0.005)
        self.assertTrue(condition(), "GTK helper transition timed out")

    def test_real_worker_with_missing_identity(self):
        self.begin(WORKER)
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(self.app.session_result.get_text(),
                         "Could not load the device identity folder.")
        self.assertTrue(self.app.sign_in.get_sensitive())

    def fixture(self, output):
        path = self.directory / "fixture_worker"
        path.write_text("#!/usr/bin/python3\n"
                        "import sys, time\n"
                        "sys.stdin.buffer.read1(8192)\n"
                        f"sys.stdout.buffer.write({output!r})\n"
                        "sys.stdout.buffer.flush()\n"
                        "sys.stdin.buffer.read()\n"
                        "time.sleep(0.15)\n", encoding="utf-8")
        path.chmod(0o700)
        return path

    def test_synthetic_session_and_close_wait_for_child(self):
        self.begin(self.fixture(b"authenticated\n"))
        self.until(lambda: self.app.session.phase is Phase.CONNECTED)
        self.app.window.close()
        self.until(lambda: self.app.session.phase is Phase.STOPPING)
        self.assertIsNotNone(self.app.window)
        self.assertFalse(self.app.sign_in.get_sensitive())
        self.until(lambda: self.app.window is None and self.app.session.phase is Phase.IDLE)

    def test_profile_store_failure_is_local_and_fixed(self):
        self.begin(self.fixture(b"profile-store-unavailable\n"))
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        message = self.app.session_result.get_text()
        self.assertIn("local security profile", message)
        self.assertIn("do not delete", message)
        self.assertNotIn(str(self.directory), message)
        self.assertTrue(self.app.sign_in.get_sensitive())

    def test_unrecognized_output_is_never_displayed(self):
        self.begin(self.fixture(b"synthetic-diagnostic\n"))
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(self.app.session_result.get_text(),
                         "The session helper could not complete the request.")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: smoke_session_gtk.py PATH-TO-YRL-DESKTOP-WORKER")
    if len(sys.argv) == 2:
        # GApplication exports process-global objects on the session bus;
        # run separate lifetimes in separate processes, as users do.
        for method in unittest.defaultTestLoader.getTestCaseNames(SessionGtkSmoke):
            subprocess.run([sys.executable, "-B", __file__, sys.argv[1],
                            "SessionGtkSmoke." + method], check=True, timeout=15)
    else:
        WORKER = Path(sys.argv.pop(1)).resolve(strict=True)
        unittest.main()
