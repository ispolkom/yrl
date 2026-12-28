"""Gtk download UI against a synthetic pipe, never a network server."""
import struct
import unittest

from smoke_catalog_worker import CatalogWorkerSmoke, record, snapshot
from smoke_local_catalog_gtk import ChosenFolder
from yrl_desktop import Desktop, Gtk, Phase


class DownloadGtkSmoke(unittest.TestCase):
    setUp = CatalogWorkerSmoke.setUp
    until = CatalogWorkerSmoke.until
    destroy = CatalogWorkerSmoke.destroy

    def open_session(self, *, cancel=False, result=3, view_target=True):
        remote = b"/srv/fixture/file.txt"
        self.target = self.directory / "Результат.txt"
        folder = self.directory / "Другая папка"
        folder.mkdir()
        self.visible = self.directory if view_target else folder
        local = str(self.target).encode()
        listing = snapshot(b"/srv/fixture", record(b"file.txt"))
        body = struct.pack("!H", len(remote)) + remote + local
        path = self.directory / "fixture_worker"
        path.write_text(f"""#!/usr/bin/python3
import struct, sys
source, sink = sys.stdin.buffer, sys.stdout.buffer
def say(kind, data=b''):
    sink.write(struct.pack('!BH',kind,len(data))+data)
    sink.flush()
def read(kind, data=b''):
    raw=source.read(3)
    assert raw and struct.unpack('!BH',raw)==(kind,len(data))
    assert source.read(len(data))==data
hello=b'YRLF\\0\\x02\\0\\0'
assert source.read(8)==hello
sink.write(hello)
sink.flush()
head=source.read(8)
assert head[:4]==b'YRLD'
a,b=struct.unpack('!HH',head[4:])
assert len(source.read(a+b))==a+b
say(21)
read(5,b'.')
listing={listing!r}
say(23,struct.pack('!I',len(listing)))
say(24,listing)
say(26)
read(6,{body!r})
say(27,struct.pack('!QQ',100,100))
if {cancel!r}:
    read(7)
    say(28,b'\\x04')
else:
    if {result} in (1, 2):
        from pathlib import Path
        Path({str(self.target)!r}).write_bytes(b"synthetic downloaded file")
    say(28,bytes([{result}]))
source.read()
""")
        path.chmod(0o700)
        self.app = Desktop(worker_detector=lambda: path)
        self.assertTrue(self.app.register())
        self.app.activate()
        self.addCleanup(self.destroy)
        host, tcp, udp, spa, gate, executor = self.app.profile_fields
        for field, value in ((host, "invalid.example"), (tcp, "2222"),
                             (gate, "01"*32), (executor, "02"*32),
                             (self.app.account, "fixture"), (self.app.password, "synthetic"),
                             (self.app.identity, str(self.directory / "none"))):
            field.set_text(value)
        self.app.catalog_mode.set_active(True)
        self.app.enable_download.set_active(True)
        self.app.sign_in.emit("clicked")
        self.until(lambda: self.app.catalog_pane.catalog is not None)
        self.assertFalse(self.app.download_pane.download.get_sensitive())
        self.app.catalog_pane.view.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
        self.assertTrue(self.app.download_pane.download.get_sensitive())
        local_pane = self.app.local_catalog
        local_pane.picker = ChosenFolder(self.visible)
        local_pane.picker_response(local_pane.picker, Gtk.ResponseType.ACCEPT)
        self.until(lambda: local_pane.catalog.catalog is not None)
        self.before = local_pane.catalog.catalog
        pane = self.app.download_pane
        saved = self.app.catalog_pane.catalog
        # A picker cancellation must not emit a download command.
        pane.picker = ChosenFolder(self.target)
        pane.picker_response(pane.picker, Gtk.ResponseType.CANCEL, saved, remote)
        self.assertFalse(pane.active)
        pane.picker = ChosenFolder(self.target)
        pane.picker_response(pane.picker, Gtk.ResponseType.ACCEPT, saved, remote)
        self.assertTrue(pane.active)
        self.assertFalse(pane.download.get_sensitive())
        self.assertFalse(self.app.catalog_pane.reload.get_sensitive())

    def test_disconnect_waits_for_confirmed_cancellation(self):
        self.open_session(cancel=True)
        pane = self.app.download_pane
        self.until(lambda: "Проверка" in pane.progress.get_text())
        self.assertNotEqual(pane.status.get_text(), "Файл сохранён.")
        self.app.catalog_stop.emit("clicked")
        self.assertEqual(self.app.session.phase, Phase.CONNECTED)
        self.assertTrue(pane.cancel_pending)
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertIn("отменено", self.app.session_result.get_text())
        self.assertFalse(self.target.exists())

    def test_destination_collision_is_not_success(self):
        self.open_session(cancel=False)
        pane = self.app.download_pane
        self.until(lambda: not pane.active)
        self.assertIn("уже есть", pane.status.get_text())
        self.assertIs(self.app.local_catalog.catalog.catalog, self.before)
        self.assertNotEqual(pane.progress.get_text(), "Сохранено")
        self.assertTrue(self.app.catalog_pane.reload.get_sensitive())
        self.app.catalog_stop.emit("clicked")
        self.until(lambda: self.app.session.phase is Phase.IDLE)


    def test_measured_rate_is_hidden_on_stall_verification_and_reset(self):
        self.open_session(cancel=True)
        pane = self.app.download_pane
        self.until(lambda: "Проверка" in pane.progress.get_text())
        self.assertFalse(pane.telemetry.get_visible())
        ns = 1_000_000_000
        stamp = [0]
        pane.clock = lambda: stamp[0]
        pane.observe_progress(100, 1000)
        self.assertFalse(pane.telemetry.get_visible())
        stamp[0] = ns
        pane.observe_progress(400, 1000)
        self.assertEqual(pane.telemetry.get_text(), "300 Б/с · Осталось передать: около 2 с")
        self.assertEqual(pane.progress.get_text(), "40% · 400 из 1,000 Б")
        self.assertTrue(pane.telemetry.get_visible())
        self.assertIsNotNone(pane.rate_timer)
        stamp[0] = 3 * ns
        self.until(lambda: not pane.telemetry.get_visible())
        self.assertIsNone(pane.rate_timer)
        stamp[0] = 4 * ns
        pane.observe_progress(500, 1000)
        stamp[0] = 5 * ns
        pane.observe_progress(800, 1000)
        self.assertTrue(pane.telemetry.get_visible())
        pane.observe_progress(1000, 1000)
        self.assertIsNone(pane.rate_timer)
        self.assertFalse(pane.telemetry.get_visible())
        self.assertIn("Проверка", pane.progress.get_text())
        self.assertNotEqual(pane.status.get_text(), "Файл сохранён.")
        self.app.catalog_stop.emit("clicked")
        self.until(lambda: self.app.session.phase is Phase.IDLE)
        self.assertFalse(pane.telemetry.get_visible())

    def test_completed_download_refreshes_same_visible_folder(self):
        self.open_session(result=1)
        local_pane = self.app.local_catalog
        self.until(lambda: any(item.name == self.target.name
                               for item in local_pane.catalog.catalog.entries))
        self.assertEqual(self.app.download_pane.status.get_text(), "Файл сохранён.")

    def test_published_sync_unconfirmed_in_another_folder_does_not_navigate(self):
        self.open_session(result=2, view_target=False)
        pane = self.app.download_pane
        self.until(lambda: not pane.active)
        self.assertIn("не подтверждена", pane.status.get_text())
        self.assertTrue(self.target.is_file())
        self.assertIs(self.app.local_catalog.catalog.catalog, self.before)
        self.assertFalse(self.app.local_catalog.pending)


if __name__ == "__main__":
    unittest.main(defaultTest="DownloadGtkSmoke")
