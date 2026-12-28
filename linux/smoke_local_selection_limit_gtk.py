"""Existing local GTK window with explicit synthetic size metadata; no copy.

Headless invocation from a repository checkout (make OUTPUT private/fresh):
  TEST_UI_LANG=ru TEST_LOGO="$PWD/docs/ux/yandi-node-logo.png" \
  TEST_SCREEN_DIR="$OUTPUT" TEST_CASE=ru-normal GSETTINGS_BACKEND=memory \
  XDG_CONFIG_HOME="$OUTPUT/config" XDG_CACHE_HOME="$OUTPUT/cache" \
  XDG_DATA_HOME="$OUTPUT/data" TMPDIR="$OUTPUT" \
  xvfb-run -a -s '-screen 0 1280x900x24 -nolisten tcp' \
  /usr/bin/python3 -B linux/smoke_local_selection_limit_gtk.py -v

Repeat with TEST_UI_LANG=en and/or python -O, unique TEST_CASE per run.
Expect five unittest methods. This native GTK smoke is separate from
headless model-test discovery and requires Gtk3 and Xvfb.
"""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import os
import tempfile
import unittest
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gdk, GLib, Gtk
from local_ui_text import apply_presentation_preferences
from local_catalog import read_local_catalog
from local_copy_queue import MAX_FILES, MAX_TOTAL_BYTES
from local_integrity import MAX_BYTES
from local_selection import local_size_label
from catalog_pane import install_catalog_theme
from local_files_window import LocalFilesWindow


def flush_events():
    while Gtk.events_pending():
        Gtk.main_iteration_do(False)


class SelectionLimitTests(unittest.TestCase):
    def setUp(self):
        scope = tempfile.TemporaryDirectory()
        self.addCleanup(scope.cleanup)
        self.root = Path(scope.name).resolve()
        self.language = os.environ["TEST_UI_LANG"]
        apply_presentation_preferences(SimpleNamespace(language=self.language, theme="dark"))
        parent = Gtk.Window()
        install_catalog_theme(Gdk.Screen.get_default())
        self.window = LocalFilesWindow(parent, Path(os.environ["TEST_LOGO"]))
        self.window.set_default_size(1200, 780)
        self.addCleanup(parent.destroy)
        self.addCleanup(self.window.destroy)
        self.window.show_all()
        flush_events()
        self.pane = self.window.pane
        self.selection = self.pane.catalog.view.get_selection()

    def load(self, sizes):
        # Actual files are tiny, and only metadata is synthesized.
        directory = self.root / "source"
        directory.mkdir()
        for i in range(len(sizes)):
            (directory / f"fixture-{i:02}.bin").write_bytes(b"fixture")
        snapshot = read_local_catalog(os.fsencode(directory))
        rows = tuple(replace(row, size=sizes[int(row.name[8:10])]) for row in snapshot.entries)
        self.pane.catalog.set_catalog(replace(snapshot, entries=rows))
        flush_events()
        self.assertEqual(self.pane.catalog.view.get_model().iter_n_children(None), len(sizes))
        self.assertTrue(all(f.stat().st_size == 7 for f in directory.iterdir()))

    def select(self, index):
        self.selection.select_path(Gtk.TreePath.new_from_indices([index]))

    def count(self):
        return self.selection.count_selected_rows()

    def capture(self, name):
        loop = GLib.MainLoop()
        GLib.timeout_add(200, lambda: (loop.quit(), False)[1])
        loop.run()
        surface = self.window.get_window()
        pix = Gdk.pixbuf_get_from_window(surface, 0, 0, surface.get_width(), surface.get_height())
        if pix is None:
            raise RuntimeError("actual local GTK screenshot unavailable")
        path = Path(os.environ["TEST_SCREEN_DIR"]) / (os.environ["TEST_CASE"] + "-" + name + ".png")
        pix.savev(str(path), "png", [], [])

    def assert_no_copy(self):
        self.assertIsNone(self.window.picker)
        self.assertIsNone(self.window.copy_dialog)
        self.assertIsNone(self.window.queue_dialog)

    def test_shortcut_rejects_aggregate_over_limit_and_preserves_selection(self):
        self.load([MAX_BYTES] * 5)
        self.select(0)
        self.assertEqual(self.count(), 1)
        self.assertTrue(self.pane._local_action("select_files"))
        self.capture("shortcut")
        # A long status must not stretch the existing horizontal buttons.
        other = self.window.destination_pane
        self.assertLessEqual(self.pane.choose.get_allocated_height(),
                             other.choose.get_allocated_height() + 8)
        self.assertLessEqual(self.pane.clear_selection.get_allocated_height(),
                             other.clear_selection.get_allocated_height() + 8)
        self.assertGreaterEqual(self.pane.note.get_allocated_width(), 200)
        self.assertEqual(self.count(), 1)
        limit = local_size_label(MAX_TOTAL_BYTES)
        expected = (f"Total size exceeds {limit}. Refine search; selection unchanged." if self.language == "en"
                    else f"Общий размер превышает {limit}. Уточните поиск; выбор не изменён.")
        self.assertEqual(self.pane.note.get_text(), expected)
        self.assert_no_copy()

    def test_manual_over_limit_is_ineligible_before_destination(self):
        self.load([MAX_BYTES] * 5)
        self.selection.select_all()
        self.assertEqual(self.count(), 5)
        self.capture("manual-over")
        self.assertIsNone(self.pane.selected_regular_files())
        self.assertFalse(self.window.queue_button.get_sensitive())
        self.window.choose_queue_destination()
        self.assert_no_copy()

    def test_exact_aggregate_boundary_is_eligible(self):
        self.load([MAX_BYTES] * 4)
        self.assertTrue(self.pane._local_action("select_files"))
        selected = self.pane.selected_regular_files()
        self.assertEqual(len(selected), 4)
        self.assertEqual(sum(row[1] for row in selected), MAX_TOTAL_BYTES)
        self.assertTrue(self.window.queue_button.get_sensitive())
        self.assert_no_copy()

    def test_single_file_limit_and_count_limit_remain(self):
        self.load([MAX_BYTES, MAX_BYTES + 1])
        self.assertTrue(self.pane._local_action("select_files"))
        selected = self.pane.selected_regular_files()
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0][1], MAX_BYTES)
        self.selection.select_all()
        self.assertIsNone(self.pane.selected_regular_files())
        self.assert_no_copy()

    def test_count_over_limit_preserves_selection(self):
        self.load([1] * (MAX_FILES + 1))
        self.select(0)
        self.assertTrue(self.pane._local_action("select_files"))
        self.assertEqual(self.count(), 1)
        self.assertIn(str(MAX_FILES), self.pane.note.get_text())
        self.selection.select_all()
        self.assertIsNone(self.pane.selected_regular_files())
        self.assert_no_copy()


if __name__ == "__main__":
    unittest.main()
