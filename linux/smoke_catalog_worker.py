"""Xvfb smoke for GUI/local worker handoff. No live server is contacted."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from test_remote_catalog import record, snapshot
from local_ui_text import english, t
from yrl_desktop import Desktop, GLib, Gtk, Phase


class CatalogWorkerSmoke(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def until(self, condition):
        context = GLib.MainContext.default()
        deadline = time.monotonic() + 6
        while not condition() and time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            time.sleep(.005)
        self.assertTrue(condition(), "GTK catalog worker transition timed out")

    def destroy(self):
        if self.app.window is not None:
            self.app.window.close()
            self.until(lambda: self.app.window is None)

    def start(self, worker, *, account="fixture"):
        self.app = Desktop(worker_detector=lambda: worker)
        self.assertTrue(self.app.register())
        self.app.activate()
        self.addCleanup(self.destroy)
        host, tcp, udp, spa, gate, executor = self.app.profile_fields
        for field, text in ((host, "invalid.example"), (tcp, "2222"),
                            (gate, "01" * 32), (executor, "02" * 32),
                            (self.app.account, account), (self.app.password, "synthetic-password"),
                            (self.app.identity, str(self.directory / "missing"))):
            field.set_text(text)
        self.app.terminal_mode.set_active(True)
        self.app.catalog_mode.set_active(True)
        self.assertFalse(self.app.terminal_mode.get_active())
        self.app.sign_in.emit("clicked")
        self.assertEqual(self.app.password.get_text(), "")
        self.assertEqual(self.app.catalog_connection.get_text(), "")

    def fixture(self, reply, *, wrong_version=False, incomplete=False):
        path = self.directory / "fixture_worker"
        proof = self.directory / "handshake-status"
        hello = b"YRLT\0\x01\0\0" if wrong_version else b"YRLF\0\x01\0\0"
        source = f"""#!/usr/bin/python3
import struct, sys
from pathlib import Path
source, sink = sys.stdin.buffer, sys.stdout.buffer
assert source.read(8) == b'YRLF\\0\\x01\\0\\0'
def emit(kind, payload=b""):
    sink.write(struct.pack("!BH", kind, len(payload)) + payload)
    sink.flush()
sink.write({hello!r})
sink.flush()
"""
        if wrong_version:
            source += f'Path({str(proof)!r}).write_text("no credentials" if not source.read(1) else "unexpected input")' + chr(10)
        else:
            source += f"""
header = source.read(8)
assert header[:4] == b"YRLD"
cfg, pw = struct.unpack("!HH", header[4:])
assert len(source.read(cfg + pw)) == cfg + pw
emit(21)
def request(path):
    kind, length = struct.unpack("!BH", source.read(3))
    assert kind == 5 and source.read(length) == path
request(b".")
data = {reply!r}
emit(23, struct.pack("!I", len(data)))
emit(24, data[:7])
if not {incomplete!r}:
    emit(24, data[7:])
emit(26)
request(b"/srv/fixture")
emit(25, b"\\x02")
source.read()
"""
        path.write_text(source)
        path.chmod(0o700)
        return path, proof

    def test_exact_worker_refuses_missing_identity(self):
        self.start(WORKER)
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(self.app.session_result.get_text(),
                         t("Не удалось загрузить папку идентификации устройства.",
                           "Could not load the device identity folder."))
        self.assertFalse(self.app.catalog_panel.get_visible())
        self.assertEqual(self.app.catalog_connection.get_text(), "")

    def test_gui_receives_atomic_catalog_and_keeps_it_on_refusal(self):
        data = snapshot(b"/srv/fixture", record("Архив".encode(), 1))
        worker, _ = self.fixture(data)
        self.start(worker, account="<fixture>\u202e")
        self.app.account.set_text("stale-form-value")
        self.until(lambda: self.app.catalog_pane.catalog is not None)
        identity = ("Connected" if english() else "Подключено") + r" · <fixture>\u{202E} @ invalid.example:2222"
        self.assertEqual(self.app.catalog_connection.get_text(), identity)
        self.assertEqual(self.app.catalog_connection.get_tooltip_text(), identity)
        from smoke_local_catalog_gtk import ChosenFolder
        local = self.app.local_catalog
        self.assertIsNone(local.catalog.catalog)
        local.picker = ChosenFolder(self.directory)
        local.picker_response(local.picker, Gtk.ResponseType.ACCEPT)
        self.until(lambda: local.catalog.catalog is not None)
        self.assertTrue(local.catalog.get_mapped())
        self.assertTrue(self.app.catalog_pane.get_mapped())
        self.assertFalse(local.catalog.up.get_sensitive())
        self.assertEqual(local.catalog.path.get_text(), str(self.directory))
        catalog = self.app.catalog_pane.catalog
        self.assertEqual(catalog.entries[0].name, "Архив")
        self.assertEqual(self.app.catalog_pane.path.get_text(), "/srv/fixture")
        self.app.catalog_pane.reload.emit("clicked")
        refusal = ("Directory exceeds the preview limit." if english()
                   else "Каталог превышает допустимый размер просмотра.")
        self.until(lambda: self.app.catalog_note.get_text() == refusal)
        self.assertEqual(self.app.catalog_note.get_text(), refusal)
        self.assertIs(self.app.catalog_pane.catalog, catalog)
        self.assertFalse(self.app.terminal_panel.get_visible())
        self.assertEqual(self.app.workspace_stack.get_visible_child_name(), "catalog")
        self.assertFalse(self.app.password.get_mapped())
        self.app.catalog_stop.emit("clicked")
        self.assertEqual(self.app.catalog_connection.get_text(), "")
        self.assertIsNone(self.app.catalog_connection.get_tooltip_text())
        self.assertIsNone(local.catalog.catalog)
        self.assertFalse(local.choose.get_sensitive())
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(self.app.workspace_stack.get_visible_child_name(), "connection")
        self.assertIsNone(self.app.catalog_pane.catalog)

    def test_incomplete_listing_never_publishes_any_rows(self):
        data = snapshot(b"/srv/fixture", record(b"private-synthetic-name"))
        worker, _ = self.fixture(data, incomplete=True)
        self.start(worker)
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertIsNone(self.app.catalog_pane.catalog)
        self.assertEqual(len(self.app.catalog_pane.model), 0)

    def test_incompatible_worker_never_receives_credentials(self):
        worker, proof = self.fixture(b"", wrong_version=True)
        self.start(worker)
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(proof.read_text(), "no credentials")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        # Each GTK application exports the same object on the session bus.
        for method in unittest.defaultTestLoader.getTestCaseNames(CatalogWorkerSmoke):
            subprocess.run([sys.executable, "-B", __file__, sys.argv[1],
                            "CatalogWorkerSmoke." + method], check=True, timeout=30)
    else:
        WORKER = Path(sys.argv.pop(1)).resolve(strict=True)
        unittest.main()
