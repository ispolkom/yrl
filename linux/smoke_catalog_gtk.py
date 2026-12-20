"""Run under Xvfb with artificial data only; no worker or network."""
import os
import sys
from pathlib import Path
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk
from catalog_pane import CatalogPane, install_catalog_theme
from remote_catalog import RemoteCatalog
from test_remote_catalog import record, snapshot

def check(ok, what):
    if not ok:
        raise RuntimeError(what)

calls = []
window = Gtk.Window(title="YRL · Linux catalog fixture")
window.set_default_size(710, 440)
header = Gtk.HeaderBar(title="YANDI Remote Link", subtitle="YRL · проверка каталога GTK",
                       show_close_button=True)
logo = Path(__file__).resolve().parents[1] / "docs" / "ux" / "yandi-node-logo.png"
window.set_icon_from_file(str(logo))
header.pack_start(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(logo), 30, 30, True)))
header.get_style_context().add_class("yrl-catalog-header")
window.set_titlebar(header)
theme = install_catalog_theme(window.get_screen())
if "contrast" in os.environ.get("GTK_THEME", "").lower() and theme is not None:
    raise RuntimeError("application palette overrode the selected high-contrast theme")
pane = CatalogPane("Сервер", calls.append)
window.add(pane)
long_name = "Отчёт за декабрь 2026 — итоговая редакция с приложением.pdf"
pane.set_catalog(RemoteCatalog.decode(snapshot(b"/srv/yrl", record("Архив".encode(), 1),
                 record(long_name.encode()), record(b"<b>literal"))))
window.show_all()
while Gtk.events_pending():
    Gtk.main_iteration_do(False)
column = pane.view.get_columns()[0]
check(column.get_resizable(), "name column cannot be resized")
column.set_fixed_width(210)
check(column.get_fixed_width() == 210, "name column width did not change")
select = pane.view.get_selection()
select.select_path(Gtk.TreePath.new_from_indices([1]))
check(pane.selected.get_text() == "/srv/yrl/" + long_name, "full path was truncated")
check(pane.model[2][1] == "<b>literal", "filename was treated as markup")
pane.view.row_activated(Gtk.TreePath.new_from_indices([0]), column)
pane.up.clicked()
check(calls == ["/srv/yrl/Архив".encode(), b"/srv"], "navigation used display text")
pane.set_busy(True)
pane.view.row_activated(Gtk.TreePath.new_from_indices([0]), column)
pane.reload.clicked()
check(len(calls) == 2, "busy pane accepted a new request")
if len(sys.argv) > 1:
    pane.set_busy(False)
    pane.view.grab_focus()
    select.select_path(Gtk.TreePath.new_from_indices([1]))
    check(pane.selected.get_text() == "/srv/yrl/" + long_name, "fixture should show selected path")
    redraw = GLib.MainLoop()
    GLib.timeout_add(200, lambda: (redraw.quit(), False)[1])
    redraw.run()
    surface = window.get_window()
    image = Gdk.pixbuf_get_from_window(surface, 0, 0, surface.get_width(), surface.get_height())
    image.savev(sys.argv[1], "png", [], [])
pane.set_busy(False)
pane.set_catalog(RemoteCatalog.decode(snapshot(b"/")))
check(pane.selected.get_text() == "" and not pane.up.get_sensitive(), "root or old selection incorrect")
window.destroy()
print(f"GTK_CATALOG_PASS={7 + (len(sys.argv) > 1)}")
