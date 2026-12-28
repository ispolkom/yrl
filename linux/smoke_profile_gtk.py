"""Offline GTK entry-point smoke test; run under xvfb-run without TCP."""
import unittest

from yrl_desktop import Desktop
from local_ui_text import t


class ProfileGtkSmoke(unittest.TestCase):
    def test_edit_validation_and_role_labels(self):
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(app.window.destroy)
        self.assertIsNone(app.worker)
        self.assertFalse(hasattr(app,"sign_in"))
        self.assertEqual(app.session_result.get_text(),t("В этой версии интерфейса нет установленного компонента сеанса.", "This UI-only preview has no installed session helper."))
        self.assertFalse(app.profile_advanced.get_expanded())
        self.assertEqual(app.main_header.get_title(), "YANDI Remote Link")
        self.assertNotEqual(app.settings_button.get_parent(), app.main_header)
        self.assertNotEqual(app.layout_button.get_parent(), app.main_header)
        host, tcp, udp, spa, gate, executor = app.profile_fields
        host.set_text("node.example")
        tcp.set_text("2222")
        gate.set_text("01" * 32)
        app.profile_check.emit("clicked")
        self.assertTrue(app.profile_result.get_text().startswith(t("Открытый ключ Executor", "Executor public key")))
        self.assertTrue(app.profile_advanced.get_expanded())
        executor.set_text("02" * 32 + "0")
        executor.emit("activate")
        self.assertTrue(app.profile_result.get_text().startswith(t("Открытый ключ Executor", "Executor public key")))
        executor.set_text("02" * 32)
        executor.emit("activate")
        self.assertEqual(app.profile_result.get_text(),
                         t("Формат корректен. Сервер и ключи не проверены.", "Format valid. Server and keys have not been verified."))
        app.profile_advanced.set_expanded(False)
        host.set_text("https://node.example")
        self.assertTrue(app.profile_result.get_text().startswith(t("Не проверено.", "Not checked.")))
        app.profile_check.emit("clicked")
        self.assertTrue(app.profile_result.get_text().startswith(t("Укажите имя узла", "Enter a host name")))
        self.assertTrue(app.profile_advanced.get_expanded())


if __name__ == "__main__":
    unittest.main()
