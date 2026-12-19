"""Offline GTK entry-point smoke test; run under xvfb-run without TCP."""
import unittest

from yrl_desktop import Desktop


class ProfileGtkSmoke(unittest.TestCase):
    def test_edit_validation_and_role_labels(self):
        app = Desktop()
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(app.window.destroy)
        host, tcp, udp, spa, gate, executor = app.profile_fields
        host.set_text("node.example")
        tcp.set_text("2222")
        gate.set_text("01" * 32)
        app.profile_check.emit("clicked")
        self.assertTrue(app.profile_result.get_text().startswith("Executor public key"))
        executor.set_text("02" * 32 + "0")
        executor.emit("activate")
        self.assertTrue(app.profile_result.get_text().startswith("Executor public key"))
        executor.set_text("02" * 32)
        executor.emit("activate")
        self.assertEqual(app.profile_result.get_text(),
                         "Format valid. Server and keys have not been verified.")
        host.set_text("https://node.example")
        self.assertTrue(app.profile_result.get_text().startswith("Not checked."))
        app.profile_check.emit("clicked")
        self.assertTrue(app.profile_result.get_text().startswith("Enter a host name"))


if __name__ == "__main__":
    unittest.main()
