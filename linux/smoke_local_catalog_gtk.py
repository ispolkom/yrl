"""GTK smoke using an explicit synthetic chooser result and real directory data."""
import hashlib
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, GLib, Gtk

from local_catalog import read_local_catalog
from local_catalog_pane import LocalCatalogPane


class ChosenFolder:
    def __init__(self, filename):
        self.filename = str(filename)
        self.destroyed = False

    def get_filename(self):
        return self.filename

    def destroy(self):
        self.destroyed = True


class LocalCatalogGtk(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "Проект"
        self.root.mkdir()
        (self.root / "Архив").mkdir()
        (self.root / "Документ").write_text("fixture")

    def setup_pane(self, reader):
        self.window = Gtk.Window()
        self.addCleanup(self.window.destroy)
        self.panel = LocalCatalogPane(self.window, reader)
        self.window.add(self.panel)
        self.window.show_all()
        self.panel.reset(True)

    def until(self, condition):
        context = GLib.MainContext.default()
        deadline = time.monotonic() + 5
        while not condition() and time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            time.sleep(.005)
        self.assertTrue(condition(), "GTK local catalog transition timed out")

    def deliver(self, response=Gtk.ResponseType.ACCEPT):
        picker = ChosenFolder(self.root)
        self.panel.picker = picker
        self.panel.picker_response(picker, response)
        self.assertTrue(picker.destroyed)

    def test_local_context_and_shortcuts_use_visible_rows(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        (self.root / "Ещё 😀.txt").write_bytes(b"abc")
        reads = []
        def read(path):
            reads.append(path)
            return read_local_catalog(path)
        self.setup_pane(read)
        panel = self.panel
        view = panel.catalog.view
        selection = view.get_selection()
        def key(keyval, state=0):
            return panel._local_key(view, SimpleNamespace(keyval=keyval, state=state))
        self.assertFalse(key(Gdk.KEY_F5))
        self.deliver()
        self.until(lambda: panel.catalog.catalog is not None)
        panel.catalog.search.set_text("Ещё")
        self.until(lambda: len(view.get_model()) == 1)
        self.assertTrue(key(Gdk.KEY_a, Gdk.ModifierType.CONTROL_MASK))
        self.assertEqual(selection.count_selected_rows(), 1)
        self.assertEqual(panel.selected_regular()[0], os.fsencode(self.root / "Ещё 😀.txt"))
        from local_catalog import LocalFileStamp
        self.assertEqual(panel.selected_regular()[2], LocalFileStamp.from_stat((self.root / "Ещё 😀.txt").stat()))
        self.assertEqual(len(reads), 1)
        for lang, first in (("ru_RU.UTF-8", "Выбрать всё"), ("en_US.UTF-8", "Select all")):
            with self.subTest(lang=lang), patch.dict(os.environ, {"LC_ALL":lang}):
                menu=panel._local_menu()
                try:
                    items=menu.get_children()
                    self.assertIn(first, items[0].get_label())
                    self.assertFalse(items[4].get_sensitive())
                    items[1].activate()
                    self.assertEqual(selection.count_selected_rows(), 0)
                    items[0].activate()
                    self.assertEqual(selection.count_selected_rows(), 1)
                finally:
                    menu.destroy()
        self.assertTrue(key(Gdk.KEY_Escape))
        self.assertEqual(selection.count_selected_rows(), 0)
        self.assertTrue(key(Gdk.KEY_f, Gdk.ModifierType.CONTROL_MASK))
        self.assertTrue(panel.catalog.search.is_focus())
        self.assertFalse(key(Gdk.KEY_Up, Gdk.ModifierType.MOD1_MASK))
        self.assertFalse(key(Gdk.KEY_F5, Gdk.ModifierType.CONTROL_MASK))
        self.assertTrue(key(Gdk.KEY_F5))
        self.until(lambda: not panel.pending)
        self.assertEqual(reads, [os.fsencode(self.root)] * 2)
        menu = panel._local_menu()
        self.assertIs(panel.context_menu, menu)
        panel.reset(False)
        self.assertIsNone(panel.context_menu)
        self.assertFalse(key(Gdk.KEY_a, Gdk.ModifierType.CONTROL_MASK))
        self.assertEqual(len(reads), 2)

    def test_select_copyable_visible_files_without_implicit_read_or_truncation(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        (self.root / "Ещё 😀.txt").write_bytes(b"abc")
        (self.root / "link").symlink_to(self.root / "Документ")
        reads=[]
        def read(path):
            reads.append(path);return read_local_catalog(path)
        self.setup_pane(read);self.deliver()
        panel=self.panel;self.until(lambda:panel.catalog.catalog is not None)
        selection=panel.catalog.view.get_selection()
        key=SimpleNamespace(keyval=Gdk.KEY_A,state=Gdk.ModifierType.CONTROL_MASK|Gdk.ModifierType.SHIFT_MASK)
        self.assertTrue(panel._local_key(panel.catalog.view,key))
        self.assertEqual(selection.count_selected_rows(),2)
        self.assertEqual({os.path.basename(row[0]) for row in panel.selected_regular_files()},{os.fsencode("Документ"),os.fsencode("Ещё 😀.txt")})
        self.assertEqual(len(reads),1)
        panel.catalog.search.set_text("Ещё");self.until(lambda:len(panel.catalog.view.get_model())==1)
        for locale,label in (("ru_RU.UTF-8","Выбрать файлы"),("en_US.UTF-8","Select files")):
            with patch.dict(os.environ,{"LC_ALL":locale}):
                menu=panel._local_menu();item=menu.get_children()[-1]
                self.assertIn(label,item.get_label());item.activate();menu.destroy()
                self.assertEqual(selection.count_selected_rows(),1)
                self.assertEqual(panel.selected_regular()[0],os.fsencode(self.root / "Ещё 😀.txt"))
        panel.catalog.search.set_text("");self.until(lambda:len(panel.catalog.view.get_model())==4)
        for i in range(32):(self.root / f"extra-{i}").write_bytes(b"x")
        panel.catalog.reload.emit("clicked");self.until(lambda:not panel.pending)
        before=selection.count_selected_rows()
        self.assertTrue(panel._local_key(panel.catalog.view,key))
        self.assertEqual(selection.count_selected_rows(),before)
        self.assertEqual(len(reads),2)
        self.assertIn("32",panel.note.get_text())
        panel.catalog.search.set_text("extra-31");self.until(lambda:len(panel.catalog.view.get_model())==1)
        self.assertTrue(panel._local_key(panel.catalog.view,key))
        self.assertEqual(selection.count_selected_rows(),1)
        self.assertIn("1",panel.note.get_text());self.assertNotIn("32",panel.note.get_text())
        self.assertEqual((self.root / "Документ").read_text(),"fixture")

    def test_context_menu_theme_pixels(self):
        from catalog_pane import install_catalog_theme
        self.setup_pane(read_local_catalog)
        screen = self.window.get_screen()
        provider = install_catalog_theme(screen)
        if provider is None:
            self.assertIn("contrast", (os.environ.get("GTK_THEME") or Gtk.Settings.get_for_screen(screen).get_property("gtk-theme-name")).lower())
            return
        self.addCleanup(Gtk.StyleContext.remove_provider_for_screen, screen, provider)
        self.deliver();self.until(lambda:self.panel.catalog.catalog is not None)
        self.assertTrue(self.panel.catalog.view.emit("popup-menu"))
        self.until(lambda:self.panel.context_menu is not None and self.panel.context_menu.get_mapped())
        menu=self.panel.context_menu
        loop=GLib.MainLoop();GLib.timeout_add(200,lambda:(loop.quit(),False)[1]);loop.run()
        surface=menu.get_window();pixels=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height())
        self.assertIsNotNone(pixels)
        expected=(255,255,255) if os.environ.get("YRL_THEME")=="light" else (22,27,34)
        raw=pixels.get_pixels();stride=pixels.get_rowstride();channels=pixels.get_n_channels()
        matched=sum(tuple(raw[y*stride+x*channels:y*stride+x*channels+3])==expected for y in range(pixels.get_height()) for x in range(pixels.get_width()))
        self.assertGreater(matched,pixels.get_width()*pixels.get_height()*0.40, "popup does not follow selected app palette")
        self.panel._dismiss_context()

    def test_select_expand_and_refresh_directory_within_chosen_root(self):
        reads = []
        main = threading.get_ident()

        def read(path):
            reads.append((threading.get_ident(), path))
            return read_local_catalog(path)

        self.setup_pane(read)
        self.deliver(Gtk.ResponseType.CANCEL)
        self.assertFalse(reads)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        self.assertEqual(self.panel.catalog.path.get_text(), str(self.root))
        self.assertFalse(self.panel.catalog.up.get_sensitive())
        self.panel.navigate(os.fsencode(self.root.parent))
        self.assertEqual(len(reads), 1)
        self.panel.catalog.view.row_activated(Gtk.TreePath.new_from_indices([0]),
                                              self.panel.catalog.view.get_column(0))
        self.until(lambda: self.panel.catalog.path.get_text().endswith("/Архив"))
        self.panel.catalog.up.emit("clicked")
        self.until(lambda: self.panel.catalog.path.get_text() == str(self.root))
        self.panel.catalog.reload.emit("clicked")
        self.until(lambda: not self.panel.pending)
        self.assertEqual(len(reads), 4)
        self.assertTrue(all(thread != main for thread, _ in reads))

    def test_multiple_local_selection_summary_and_reset(self):
        (self.root / "Отчёт — длинное имя 😀.txt").write_bytes(b"0123456789")
        self.setup_pane(read_local_catalog)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        selection = self.panel.catalog.view.get_selection()
        self.assertEqual(selection.get_mode(), Gtk.SelectionMode.MULTIPLE)
        selection.select_path(Gtk.TreePath.new_from_indices([1]))
        self.assertTrue(self.panel.clear_selection.get_sensitive())
        self.assertIn("Документ", self.panel.catalog.selected.get_text())
        selection.select_path(Gtk.TreePath.new_from_indices([2]))
        self.assertIn("Выбрано: 2", self.panel.catalog.selected.get_text())
        self.assertIn("17 Б", self.panel.catalog.selected.get_text())
        selection.select_path(Gtk.TreePath.new_from_indices([0]))
        self.assertIn("папок: 1", self.panel.catalog.selected.get_text())
        self.assertIn("17 Б", self.panel.catalog.selected.get_text())
        self.panel.clear_selection.emit("clicked")
        self.assertEqual(selection.count_selected_rows(), 0)
        self.assertFalse(self.panel.clear_selection.get_sensitive())
        selection.select_all()
        self.panel.catalog.reload.emit("clicked")
        self.until(lambda: not self.panel.pending)
        self.assertEqual(selection.count_selected_rows(), 0)
        self.assertEqual(self.panel.catalog.selected.get_text(), "")
        selection.select_all()
        self.panel.reset(False)
        self.assertEqual(selection.count_selected_rows(), 0)
        self.assertFalse(self.panel.clear_selection.get_sensitive())

    def test_local_digest_explicit_read_and_selection_lifecycle(self):
        self.setup_pane(read_local_catalog)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        selection = self.panel.catalog.view.get_selection()
        pane = self.panel.integrity
        self.assertFalse(pane.start.get_sensitive())
        selection.select_path(Gtk.TreePath.new_from_indices([1]))
        self.assertTrue(pane.start.get_sensitive())
        self.assertEqual(pane.output.get_text(), "")
        expected = hashlib.sha256(b"fixture").hexdigest()
        pane.reference.set_text(expected.upper())
        self.assertIn("Ожидается результат", pane.comparison.get_text())
        pane.start.emit("clicked")
        self.until(lambda: pane.job is None)
        self.assertEqual(pane.output.get_text(), expected)
        self.assertIn("суммы совпадают", pane.comparison.get_text())
        pane.reference.set_text("0" * 64)
        self.assertIn("НЕ совпадают", pane.comparison.get_text())
        pane.reference.set_text(expected + "  fixture")
        self.assertIn("ровно 64", pane.comparison.get_text())
        self.assertEqual(pane.bar.get_fraction(), 1)
        self.assertIn("Не подтверждение передачи", pane.status.get_text())
        selection.select_all()
        self.assertFalse(pane.start.get_sensitive())
        self.assertEqual(pane.output.get_text(), "")
        self.assertEqual(pane.reference.get_text(), "")
        self.assertIn("не проверялось", pane.comparison.get_text())

    def test_local_digest_cancel_and_stale_result(self):
        self.setup_pane(read_local_catalog)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        pane = self.panel.integrity
        selection = self.panel.catalog.view.get_selection()
        selection.select_path(Gtk.TreePath.new_from_indices([1]))
        started, allow = threading.Event(), threading.Event()

        def read(path, size, modified, cancel, progress):
            started.set()
            allow.wait(5)
            # A late result must not become visible even if the worker has
            # already finished and returns success after cancellation.
            return "a" * 64

        self.addCleanup(allow.set)
        pane.digest = read
        pane.start.emit("clicked")
        self.until(started.is_set)
        pane.cancel.emit("clicked")
        allow.set()
        self.until(lambda: pane.job is None)
        self.assertIn("Отменено", pane.status.get_text())
        self.assertEqual(pane.output.get_text(), "")
        started.clear()
        allow.clear()
        pane.start.emit("clicked")
        self.until(started.is_set)
        self.panel.reset(False)
        allow.set()
        self.until(lambda: pane.job is None)
        self.assertFalse(pane.start.get_sensitive())
        self.assertEqual(pane.output.get_text(), "")

    def test_local_filter_mapping_and_digest_selection(self):
        (self.root / "База").mkdir()
        (self.root / "Отчёт.txt").write_bytes(b"selected-report")
        (self.root / "Ёлка.txt").write_bytes(b"another")
        reads = []

        def read(path):
            reads.append(path)
            return read_local_catalog(path)

        self.setup_pane(read)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        catalog = self.panel.catalog
        selection = catalog.view.get_selection()
        selection.select_path(Gtk.TreePath.new_from_indices([2]))
        self.panel.integrity.reference.set_text("a" * 64)
        self.assertIn("5 из 5", catalog.search_count.get_text())
        catalog.search.set_text("ОТЧЁТ")
        self.assertEqual(len(reads), 1)
        self.assertEqual(catalog.search_count.get_text(), "1 из 5")
        self.assertEqual(selection.count_selected_rows(), 0)
        self.assertEqual(self.panel.integrity.reference.get_text(), "")
        selection.select_path(Gtk.TreePath.new_from_indices([0]))
        self.assertIn("Отчёт.txt", catalog.selected.get_text())
        self.panel.integrity.start.emit("clicked")
        self.until(lambda: self.panel.integrity.job is None)
        self.assertEqual(self.panel.integrity.output.get_text(), hashlib.sha256(b"selected-report").hexdigest())
        catalog.search.set_text("ЁЛКА")
        self.assertEqual(catalog.search_count.get_text(), "1 из 5")
        self.assertEqual(self.panel.integrity.output.get_text(), "")
        catalog.search.set_text("несуществующий")
        self.assertEqual(catalog.search_count.get_text(), "0 из 5")
        self.assertFalse(self.panel.integrity.start.get_sensitive())
        catalog.search.set_text("БАЗА")
        self.assertEqual(catalog.search_count.get_text(), "1 из 5")
        catalog.view.row_activated(Gtk.TreePath.new_from_indices([0]), catalog.view.get_column(0))
        self.until(lambda: not self.panel.pending)
        self.assertTrue(catalog.path.get_text().endswith("/База"))
        self.assertEqual(catalog.search.get_text(), "")
        self.assertEqual(catalog.search_count.get_text(), "0 из 0")
        self.assertEqual(len(reads), 2)

    def test_local_sort_after_search_keeps_raw_identity_and_clears_digest(self):
        (self.root / "Sort-Я-10.txt").write_bytes(b"x" * 10)
        (self.root / "Sort-😀-2048.txt").write_bytes(b"z" * 2048)
        reads = []
        def read(path):
            reads.append(path)
            return read_local_catalog(path)
        self.setup_pane(read)
        self.deliver()
        self.until(lambda: self.panel.catalog.catalog is not None)
        catalog = self.panel.catalog
        catalog.search.set_text("sort-")
        selection = catalog.view.get_selection()
        catalog.sort_columns["size"].emit("clicked")
        selection.select_path(Gtk.TreePath.new_from_indices([0]))
        self.assertTrue(self.panel.selected_regular()[0].endswith("Sort-Я-10.txt".encode()))
        self.panel.integrity.reference.set_text("a" * 64)
        catalog.sort_columns["size"].emit("clicked")
        self.assertEqual(selection.count_selected_rows(),0)
        self.assertEqual(self.panel.integrity.reference.get_text(),"")
        self.assertEqual(catalog.search.get_text(),"sort-")
        selection.select_path(Gtk.TreePath.new_from_indices([0]))
        self.assertTrue(self.panel.selected_regular()[0].endswith("Sort-😀-2048.txt".encode()))
        self.assertEqual(catalog.view.get_model()[0][2],"2,0 КиБ")
        self.assertRegex(catalog.view.get_model()[0][4],r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
        self.panel.integrity.start.emit("clicked")
        self.until(lambda:self.panel.integrity.job is None)
        self.assertEqual(self.panel.integrity.output.get_text(),hashlib.sha256(b"z" * 2048).hexdigest())
        self.assertEqual(len(reads),1)

    def test_destroyed_pane_discards_pending_directory(self):
        started, allow = threading.Event(), threading.Event()

        def read(path):
            result = read_local_catalog(path)
            started.set()
            allow.wait(5)
            return result

        self.addCleanup(allow.set)
        self.setup_pane(read)
        self.deliver()
        self.until(started.is_set)
        self.panel.destroy()
        self.assertTrue(self.panel.closed)
        allow.set()
        self.until(lambda: not self.panel.pending)

    def test_disconnected_workspace_discards_in_flight_result(self):
        started, allow = threading.Event(), threading.Event()

        def read(path):
            result = read_local_catalog(path)
            started.set()
            allow.wait(5)
            return result

        self.addCleanup(allow.set)
        self.setup_pane(read)
        self.deliver()
        self.until(started.is_set)
        self.panel.reset(False)
        self.panel.reset(True)
        self.assertFalse(self.panel.choose.get_sensitive())
        allow.set()
        self.until(lambda: not self.panel.pending)
        self.assertTrue(self.panel.choose.get_sensitive())
        self.assertEqual(len(self.panel.catalog.model), 0)
        self.assertIsNone(self.panel.root)


if __name__ == "__main__":
    unittest.main()
