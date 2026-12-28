"""Native app entry smoke using only an explicit artificial local folder."""
import hashlib
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk

from local_copy import CopyCancelled
from local_copy_dialog import LocalCopyDialog
from remote_catalog import display_bytes
from session_state import Phase
from yrl_desktop import Desktop


class FixturePicker:
    def __init__(self, path):
        self.path = path
    def get_filename(self):
        return str(self.path)
    def destroy(self):
        pass


class LocalFilesEntrySmoke(unittest.TestCase):
    def until(self, condition):
        context = GLib.MainContext.default()
        deadline = time.monotonic() + 5
        while not condition() and time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            time.sleep(.005)
        self.assertTrue(condition(), "local entry transition timed out")

    def test_queue_success_fraction_and_current_phase_telemetry(self):
        from dataclasses import replace
        from local_copy_queue_dialog import LocalCopyQueueDialog
        from local_copy_queue import Item,State
        parent=Gtk.Window()
        base=Item(b"/fixture/a",1024*1024,0,b"/fixture/new/a")
        other=Item(b"/fixture/b",1024*1024,0,b"/fixture/new/b")
        dlg=LocalCopyQueueDialog(parent,(base,other))
        try:
            clock=[0];dlg.clock=lambda:clock[0];dlg.started=True;dlg.job={}
            dlg._show((replace(base,state=State.COPY,done=0),other))
            clock[0]=1_100_000_000;dlg._show((replace(base,state=State.COPY,done=512*1024),other))
            self.assertIn("МиБ/с" if "МиБ/с" in dlg.telemetry.get_text() else "КиБ/с",dlg.telemetry.get_text())
            self.assertEqual(dlg.bar.get_fraction(),0)
            clock[0]=1_200_000_000;dlg._show((replace(base,state=State.VERIFY,done=0),other))
            self.assertEqual(dlg.telemetry.get_text(),"")
            clock[0]=3_400_000_000;dlg.cancel_event.set();dlg._show((replace(base,state=State.VERIFY,done=100),other));self.assertEqual(dlg.telemetry.get_text(),"")
            dlg.job=None;dlg._show((replace(base,state=State.SAVED),replace(other,state=State.CANCELLED)))
            self.assertEqual(dlg.bar.get_fraction(),.5);self.assertIn("Частично",dlg.outcome.get_text());self.assertIn("обработано: 2 / 2",dlg.status.get_text())
        finally:dlg.destroy();parent.destroy()

    def test_copy_confirmation_displays_distinct_names_and_full_paths(self):
        # Only synthetic paths; opening this dialog must not read or write them.
        prefix = os.fsencode("/fixture/" + "Длинный каталог/" * 14)
        source = prefix + b"original <&>\n.txt"
        dest = prefix + b"copy \xff.txt"
        parent = Gtk.Window()
        dialog = LocalCopyDialog(parent, (source, 17, 0), dest)
        try:
            self.assertEqual(dialog.source_name.get_text(), "Источник: " + display_bytes(os.path.basename(source)))
            self.assertEqual(dialog.destination_name.get_text(), "Новое локальное имя: " + display_bytes(os.path.basename(dest)))
            for field, raw in ((dialog.source_field, source), (dialog.destination_field, dest)):
                self.assertEqual(field.get_text(), display_bytes(raw))
                self.assertEqual(field.get_tooltip_text(), display_bytes(raw))
                self.assertEqual(field.get_accessible().get_description(), display_bytes(raw))
                self.assertFalse(field.get_editable())
            self.assertIsNone(dialog.job)
            self.assertEqual(dialog.destination, dest)
        finally:
            dialog.destroy()
            parent.destroy()

    def test_copy_readback_completion_is_not_publication(self):
        parent = Gtk.Window()
        dialog = LocalCopyDialog(parent, (b"/fixture/source", 100, 0), b"/fixture/new")
        try:
            # Simulate the last readback sample while final checks/publication
            # have not yet returned. No filesystem operation is started.
            job = {"cancel": threading.Event(), "progress": ("verify", 100, 100)}
            dialog.job = job
            dialog._tick(job)
            self.assertLess(dialog.bar.get_fraction(), 1.0, "readback alone is not saved")
            self.assertFalse(dialog.published)
            self.assertEqual(dialog.result.get_text(), "")
            self.assertIn("сохранение", dialog.status.get_text())
            self.assertFalse(dialog.telemetry.get_visible())
            job["progress"] = ("verify", 0, 0)
            dialog._tick(job)
            self.assertLess(dialog.bar.get_fraction(), 1.0, "empty file still awaits publication")
        finally:
            dialog.destroy()
            parent.destroy()

    def test_copy_telemetry_observed_current_phase_only(self):
        ns = 1_000_000_000
        now = [0]
        parent = Gtk.Window()
        dialog = LocalCopyDialog(parent, (b"/fixture/source", 1000, 0), b"/fixture/new", clock=lambda: now[0])
        try:
            job = {"cancel": threading.Event(), "progress": ("copy", 0, 1000)}
            dialog.job = job
            dialog.show_all()
            dialog._tick(job)
            self.assertFalse(dialog.telemetry.get_visible())
            now[0] = ns
            job["progress"] = ("copy", 100, 1000)
            dialog._tick(job)
            self.assertTrue(dialog.telemetry.get_visible())
            self.assertIn("100 Б/с", dialog.telemetry.get_text())
            self.assertIn("До конца этапа", dialog.telemetry.get_text())
            now[0] = 3 * ns
            dialog._tick(job)
            self.assertFalse(dialog.telemetry.get_visible(), "stale rate hidden")
            now[0] = 4 * ns
            job["progress"] = ("verify", 0, 1000)
            dialog._tick(job)
            self.assertFalse(dialog.telemetry.get_visible(), "new phase has no inherited rate")
            now[0] = 5 * ns
            job["progress"] = ("verify", 200, 1000)
            dialog._tick(job)
            self.assertTrue(dialog.telemetry.get_visible())
            self.assertIn("200 Б/с", dialog.telemetry.get_text())
            dialog._cancel()
            self.assertFalse(dialog.telemetry.get_visible())
            dialog._tick(job)
            self.assertFalse(dialog.telemetry.get_visible())
            self.assertIn("Отмена запрошена", dialog.status.get_text())
        finally:
            dialog.destroy()
            parent.destroy()

    def test_unverified_upload_stays_unavailable(self):
        # A non-executable sentinel exposes the controls without starting a Worker.
        app = Desktop(worker_detector=lambda: object())
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        self.assertIsNone(app.worker)
        self.assertEqual(app.upload_unavailable.get_label(), "Отправить")
        self.assertFalse(app.upload_unavailable.get_sensitive())
        self.assertIn("без замены", app.upload_notice.get_text())
        self.assertEqual(app.upload_unavailable.get_tooltip_text(), app.upload_notice.get_text())
        self.assertEqual(app.upload_unavailable.get_accessible().get_description(), app.upload_notice.get_text())
        # Choosing the existing download mode must not imply upload support.
        app.catalog_mode.set_active(True)
        app.enable_download.set_active(True)
        self.assertFalse(app.upload_unavailable.get_sensitive())
        app.catalog_mode.set_active(False)
        self.assertFalse(app.upload_unavailable.get_sensitive())
        self.assertIsNone(app.worker)

    def test_explicit_local_queue_is_part_of_existing_window(self):
        from local_copy_queue import State
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        app.local_files_button.emit("clicked")
        local = app.local_files_window
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = {"А.txt": b"alpha", "Б.txt": b"beta"}
            for name, value in sources.items():
                (root / name).write_bytes(value)
            dest = root / "dest"
            dest.mkdir()
            (dest / "А.txt").write_bytes(b"old")
            self.assertIsNone(local.destination_pane.catalog.catalog)
            self.assertIsNone(local._destination_folder_hint())
            dest_picker = FixturePicker(dest)
            local.destination_pane.picker = dest_picker
            local.destination_pane.picker_response(dest_picker,Gtk.ResponseType.ACCEPT)
            self.until(lambda: local.destination_pane.catalog.catalog is not None)
            self.assertEqual(local._destination_folder_hint(),str(dest))
            self.assertEqual(local.destination_pane.catalog.path.get_tooltip_text(),str(dest))
            self.assertIsNone(local.pane.catalog.catalog)
            picker = FixturePicker(root)
            local.pane.picker = picker
            local.pane.picker_response(picker, Gtk.ResponseType.ACCEPT)
            self.until(lambda: local.pane.catalog.catalog is not None)
            selected = local.pane.catalog.view.get_selection()
            for index, row in enumerate(local.pane.catalog.catalog.entries):
                if row.name in sources:
                    selected.select_path(Gtk.TreePath.new_from_indices([index]))
            self.assertFalse(local.copy_button.get_sensitive())
            self.assertTrue(local.queue_button.get_sensitive())
            picker = FixturePicker(dest)
            local.picker = picker
            local.queue_destination_chosen(picker, Gtk.ResponseType.ACCEPT, local.pane.selected_regular_files())
            dialog = local.queue_dialog
            self.assertIsNotNone(dialog)
            self.assertFalse((dest / "Б.txt").exists(), "queue must not start before confirmation")
            self.assertFalse(dialog.cancel.get_sensitive())
            self.assertEqual(len(dialog.model), 2)
            self.assertFalse(local.queue_button.get_sensitive())
            dialog.start.emit("clicked")
            self.until(lambda: dialog.job is None)
            self.assertEqual({row.state for row in dialog.rows}, {State.EXISTS, State.SAVED})
            self.assertIn("Сохранено: 1", dialog.status.get_text())
            self.assertEqual(dialog.bar.get_text(), "Сохранено файлов 1 / 2")
            self.assertEqual(dialog.bar.get_fraction(), .5)
            self.assertIn("Частично", dialog.outcome.get_text())
            self.assertEqual((dest / "А.txt").read_bytes(), b"old")
            self.assertEqual((dest / "Б.txt").read_bytes(), b"beta")
            saved = next(row for row in dialog.rows if row.state is State.SAVED)
            self.assertEqual(saved.sha256, hashlib.sha256(b"beta").hexdigest())
            self.assertEqual([row[3] for row in dialog.model if row[3]], [saved.sha256])
            self.assertFalse(dialog.start.get_sensitive())
            for name, value in sources.items():
                self.assertEqual((root / name).read_bytes(), value)
            self.assertEqual(list(dest.glob(".yrl-local-*")), [])
            self.assertIsNone(app.worker)
            dialog.destroy()
            self.assertIsNone(local.queue_dialog)
            self.until(lambda: not local.destination_pane.pending and len(local.destination_pane.catalog.catalog.entries)==2)
            self.assertEqual(local.destination_pane.catalog.catalog.raw_path,os.fsencode(dest))
            self.assertEqual({row.name for row in local.destination_pane.catalog.catalog.entries},{"А.txt","Б.txt"})
            output=os.environ.get('YRL_TWO_PANE_OUTPUT')
            if output:
                from gi.repository import Gdk
                local.resize(900,620);local.present()
                for _ in range(20):
                    while Gtk.events_pending():Gtk.main_iteration_do(False)
                    time.sleep(.015)
                self.assertIsNone(local.queue_dialog)
                self.assertTrue(local.pane.get_mapped() and local.destination_pane.get_mapped())
                surface=local.get_window();frame=surface.get_frame_extents();root_window=Gdk.get_default_root_window()
                x=max(0,frame.x);y=max(0,frame.y);w=min(root_window.get_width()-x,frame.width);h=min(root_window.get_height()-y,frame.height)
                image=Gdk.pixbuf_get_from_window(root_window,x,y,w,h);self.assertIsNotNone(image)
                image.savev(str(Path(output)/'two-local-panes.png'),'png',[],[])

            # A second queue performs real local copies; pause the second
            # verification until the real Cancel button is pressed.
            from unittest.mock import patch
            from local_copy_queue import run as run_queue
            dest2 = root / "dest2"
            dest2.mkdir()
            picker = FixturePicker(dest2)
            local.picker = picker
            local.queue_destination_chosen(picker, Gtk.ResponseType.ACCEPT, local.pane.selected_regular_files())
            dialog = local.queue_dialog
            self.assertIsNotNone(dialog)
            arrived, resume = threading.Event(), threading.Event()
            self.addCleanup(resume.set)
            def controlled(items, cancel, notify):
                def hold(rows):
                    notify(rows)
                    if rows[1].state is State.VERIFY:
                        arrived.set()
                        if not resume.wait(5):
                            raise RuntimeError("fixture barrier timed out")
                return run_queue(items, cancel, hold)
            with patch("local_copy_queue_dialog.run", controlled):
                dialog.start.emit("clicked")
                self.until(arrived.is_set)
                dialog.cancel.emit("clicked")
                self.assertFalse(dialog.close_button.get_sensitive())
                resume.set()
                self.until(lambda: dialog.job is None)
            self.assertEqual([row.state for row in dialog.rows], [State.SAVED, State.CANCELLED])
            self.assertTrue(dialog.close_button.get_sensitive())
            self.assertEqual(len(list(dest2.iterdir())), 1)
            self.assertEqual(list(dest2.glob(".yrl-local-*")), [])
            dialog.destroy()
            self.assertEqual(local.destination_pane.catalog.catalog.raw_path,os.fsencode(dest),"unrelated destination is never automatically browsed")
            self.assertIsNone(app.worker)
            dialog.destroy()

    def test_queue_long_names_leave_outcomes_visible(self):
        from local_copy_queue import plan
        from local_copy_queue_dialog import LocalCopyQueueDialog
        parent = Gtk.Window()
        parent.show_all()
        items = plan([(os.fsencode("/fixture/" + "Длинный каталог/" * 12 + f"Документ {i}.txt"), 17, 0)
                      for i in range(3)], os.fsencode("/fixture/" + "Назначение/" * 12 + "Папка"))
        dialog = LocalCopyQueueDialog(parent, items)
        try:
            dialog.show_all()
            self.until(lambda: dialog.view.get_allocated_width() > 1)
            # Process one redraw cycle before measuring the actual native layout.
            loop = GLib.MainLoop()
            GLib.timeout_add(200, lambda: (loop.quit(), False)[1])
            loop.run()
            h = dialog.scroll.get_hadjustment()
            v = dialog.scroll.get_vadjustment()
            self.assertLessEqual(h.get_upper(), h.get_page_size() + 1,
                                 "default viewport must show the outcome/hash columns")
            self.assertLessEqual(v.get_upper(), v.get_page_size() + 1,
                                 "three short rows must be visible at default height")
            from dataclasses import replace
            from local_copy_queue import State
            digest = "ab" * 32
            dialog._show((items[0], replace(items[1], state=State.SAVED, done=17, sha256=digest), items[2]))
            dialog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([1]))
            expected = (display_bytes(items[1].source), display_bytes(items[1].destination),
                        "Сохранено: 17 Б", digest)
            for field, text in zip(dialog.detail_fields, expected):
                self.assertEqual(field.get_text(), text)
                self.assertEqual(field.get_tooltip_text(), text)
                self.assertEqual(field.get_accessible().get_description(), text)
                self.assertFalse(field.get_editable())
        finally:
            dialog.destroy()
            parent.destroy()

    def test_main_close_waits_for_local_queue_cleanup(self):
        # Exercise the actual main-window delete handler while a real local
        # copy is staged. No connection or Worker is created.
        from unittest.mock import patch
        from local_copy_queue import State, plan, run as run_queue
        from local_copy_queue_dialog import LocalCopyQueueDialog
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        app.show_local_files()
        local = app.local_files_window
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sources = [root / "A.txt", root / "B.txt"]
            for i, path in enumerate(sources):
                path.write_bytes(bytes([65+i]) * 4096)
            dest = root / "dest"
            dest.mkdir()
            items = plan([(os.fsencode(p), p.stat().st_size, int(p.stat().st_mtime))
                          for p in sources], os.fsencode(dest))
            dialog = LocalCopyQueueDialog(local, items)
            local.queue_dialog = dialog
            dialog.connect("destroy", local._queue_closed)
            dialog.show_all()
            arrived, resume = threading.Event(), threading.Event()
            daemon = []
            def controlled(items, cancel, notify):
                daemon.append(threading.current_thread().daemon)
                def hold(rows):
                    notify(rows)
                    if rows[1].state is State.VERIFY:
                        arrived.set()
                        if not resume.wait(5):
                            raise RuntimeError("fixture barrier timed out")
                return run_queue(items, cancel, hold)
            with patch("local_copy_queue_dialog.run", controlled):
                dialog.start.emit("clicked")
                self.until(arrived.is_set)
                try:
                    self.assertTrue(app.close_window(), "main close must wait for cleanup")
                    self.assertTrue(local._defer_close(), "local close must wait for cleanup")
                    self.assertTrue(dialog.cancel_event.is_set())
                    self.assertFalse(dialog.close_button.get_sensitive())
                    self.assertIs(app.local_files_window, local)
                finally:
                    dialog.cancel_event.set()
                    resume.set()
                    self.until(lambda: dialog.job is None)
            self.assertEqual(daemon, [False], "local write cleanup must survive normal interpreter exit")
            self.assertEqual([row.state for row in dialog.rows], [State.SAVED, State.CANCELLED])
            self.assertEqual((dest / "A.txt").read_bytes(), sources[0].read_bytes())
            self.assertFalse((dest / "B.txt").exists())
            self.assertEqual(list(dest.glob(".yrl-local-*")), [])
            self.assertTrue(dialog.close_button.get_sensitive())
            self.assertFalse(app.close_window(), "normal close allowed after cleanup")
            self.assertFalse(local._defer_close(), "local close allowed after cleanup")
            self.assertIsNone(app.worker)
            dialog.destroy()

    def test_local_copy_refuses_changed_selection_before_start(self):
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        app.local_files_button.emit("clicked")
        local = app.local_files_window
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source, replacement, target = path / "Яна.txt", path / "new", path / "copy.txt"
            source.write_bytes(b"old")
            info = source.stat()
            picker = FixturePicker(path)
            local.pane.picker = picker
            local.pane.picker_response(picker, Gtk.ResponseType.ACCEPT)
            self.until(lambda: local.pane.catalog.catalog is not None)
            local.pane.catalog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
            self.assertTrue(local.copy_button.get_sensitive())
            picker = FixturePicker(target)
            local.picker = picker
            local.destination_chosen(picker, Gtk.ResponseType.ACCEPT, local.pane.selected_regular())
            dialog = local.copy_dialog
            self.assertIsNotNone(dialog)
            replacement.write_bytes(b"new")
            os.utime(replacement, ns=(info.st_atime_ns, info.st_mtime_ns))
            os.replace(replacement, source)
            dialog.start.emit("clicked")
            self.until(lambda: dialog.job is None)
            self.assertFalse(target.exists())
            self.assertFalse(list(path.glob(".yrl-local-*")))
            self.assertEqual(source.read_bytes(), b"new")
            self.assertEqual(dialog.result.get_text(), "")
            self.assertIn("Копия не создана", dialog.status.get_text())
            self.assertFalse(dialog.start.get_sensitive())
            dialog.destroy()
            self.assertIsNone(app.worker)

    def test_explicit_local_copy_no_replace_and_cancel(self):
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        app.local_files_button.emit("clicked")
        local = app.local_files_window
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = path / "Файл.txt"
            source.write_bytes(b"fixture-copy")
            target = path / "Новая копия.txt"
            picker = FixturePicker(path)
            local.pane.picker = picker
            local.pane.picker_response(picker, Gtk.ResponseType.ACCEPT)
            self.until(lambda: local.pane.catalog.catalog is not None)
            self.assertFalse(local.copy_button.get_sensitive())
            local.pane.catalog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
            self.assertTrue(local.copy_button.get_sensitive())

            def choose(dest):
                picker = FixturePicker(dest)
                local.picker = picker
                local.destination_chosen(picker, Gtk.ResponseType.ACCEPT, local.pane.selected_regular())
                self.assertIsNotNone(local.copy_dialog)
                return local.copy_dialog

            dialog = choose(target)
            self.assertFalse(target.exists(), "selection alone must not copy")
            dialog.start.emit("clicked")
            self.until(lambda: dialog.job is None)
            self.assertEqual(target.read_bytes(), source.read_bytes())
            self.assertEqual(dialog.result.get_text(), hashlib.sha256(b"fixture-copy").hexdigest())
            self.assertIn("без замены", dialog.status.get_text())
            self.assertEqual(dialog.bar.get_fraction(), 1.0)
            self.assertFalse(dialog.telemetry.get_visible())
            self.assertFalse(dialog.start.get_sensitive())
            dialog.destroy()
            self.until(lambda: not local.pane.pending)
            self.assertTrue(any(row.name == "Новая копия.txt" for row in local.pane.catalog.catalog.entries))
            self.assertFalse(local.copy_button.get_sensitive())
            for index, row in enumerate(local.pane.catalog.catalog.entries):
                if row.name == "Файл.txt":
                    local.pane.catalog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([index]))
                    break
            self.assertTrue(local.copy_button.get_sensitive())
            dialog = choose(target)
            before = target.stat().st_ino
            dialog.start.emit("clicked")
            self.until(lambda: dialog.job is None)
            self.assertIn("существует", dialog.status.get_text())
            self.assertEqual(target.stat().st_ino, before)
            self.assertEqual(dialog.result.get_text(), "")
            dialog.destroy()

            cancelled = path / "Отмена.txt"
            dialog = choose(cancelled)
            started, allowed = threading.Event(), threading.Event()

            daemon = []
            def fake_copy(*args):
                daemon.append(threading.current_thread().daemon)
                started.set()
                allowed.wait(5)
                raise CopyCancelled("fixture")

            self.addCleanup(allowed.set)
            dialog.copy = fake_copy
            dialog.start.emit("clicked")
            self.until(started.is_set)
            dialog.cancel.emit("clicked")
            self.assertTrue(local._defer_close())
            self.assertTrue(app.close_window())
            self.assertTrue(dialog.job["cancel"].is_set())
            self.assertEqual(daemon, [False])
            self.assertFalse(dialog.close_button.get_sensitive())
            allowed.set()
            self.until(lambda: dialog.job is None)
            self.assertIn("Отменено", dialog.status.get_text())
            self.assertFalse(cancelled.exists())
            dialog.destroy()
            self.assertEqual(list(path.glob(".yrl-local-*")), [])
            self.assertIsNone(app.worker)
            self.assertEqual(app.session.phase, Phase.IDLE)
        app.window.destroy()

    def test_entry_without_worker_and_actual_local_integrity(self):
        app = Desktop(worker_detector=lambda: None)
        self.assertTrue(app.register())
        app.activate()
        self.assertTrue(app.window.get_style_context().has_class("yrl-main-surface"))
        self.assertTrue(app.workspace_stack.get_child_by_name("connection").get_style_context().has_class("yrl-connection-workspace"))
        if "contrast" in os.environ.get("GTK_THEME", "").lower():
            self.assertIsNone(app.catalog_theme)
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        self.assertEqual(app.session.phase, Phase.IDLE)
        app.local_files_button.emit("clicked")
        local = app.local_files_window
        self.assertIsNotNone(local)
        self.assertIs(local.get_transient_for(), app.window)
        self.assertTrue(local.get_style_context().has_class("yrl-main-surface"))
        self.assertIn("Сетевая передача недоступна", local.notice.get_text())
        self.assertTrue(local.pane.active)
        app.local_files_button.emit("clicked")
        self.assertIs(app.local_files_window, local)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "Файл 😀.txt").write_bytes(b"synthetic-local-entry")
            picker = FixturePicker(path)
            local.pane.picker = picker
            local.pane.picker_response(picker, Gtk.ResponseType.ACCEPT)
            self.until(lambda: local.pane.catalog.catalog is not None)
            selection = local.pane.catalog.view.get_selection()
            selection.select_path(Gtk.TreePath.new_from_indices([0]))
            pane = local.pane.integrity
            self.assertEqual(pane.output.get_text(), "")
            self.assertTrue(pane.start.get_sensitive())
            pane.reference.set_text(hashlib.sha256(b"synthetic-local-entry").hexdigest())
            pane.start.emit("clicked")
            self.until(lambda: pane.job is None)
            self.assertEqual(pane.output.get_text(), hashlib.sha256(b"synthetic-local-entry").hexdigest())
            self.assertIn("суммы совпадают", pane.comparison.get_text())
            self.assertIsNone(app.worker)
            self.assertEqual(app.session.phase, Phase.IDLE)
        local.destroy()
        self.assertIsNone(app.local_files_window)
        app.local_files_button.emit("clicked")
        self.assertIsNotNone(app.local_files_window)
        self.assertIsNone(app.local_files_window.pane.catalog.catalog)
        app.window.destroy()
        self.assertIsNone(app.local_files_window)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    else:
        # A registered Gtk.Application exports objects on the process's
        # shared session-bus connection. Destroying its window does not
        # release that registration. Run each real application lifecycle
        # in its own process, preserving the deployed application ID.
        options = ["-B"] + (["-" + "O" * sys.flags.optimize] if sys.flags.optimize else [])
        names = unittest.defaultTestLoader.getTestCaseNames(LocalFilesEntrySmoke)
        failures = []
        for name in names:
            result = subprocess.run([sys.executable, *options, str(Path(__file__).resolve()),
                                     "LocalFilesEntrySmoke." + name], check=False)
            if result.returncode:
                failures.append(name)
        print(f"GTK application lifecycle fixtures: {len(names) - len(failures)}/{len(names)} passed", flush=True)
        if failures:
            print("Failed: " + ", ".join(failures), file=sys.stderr)
        sys.exit(int(bool(failures)))
