"""Native GTK file pane. Reads are requested from an injected controller."""
import os
from gi.repository import Gtk, Pango

from remote_catalog import CatalogError, EntryKind, RemoteCatalog

_NODE = b"""
.yrl-catalog-header {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  box-shadow: none; border-color: #707E8F;
}
.yrl-catalog-header label { color: #E6EDF3; }
.yrl-catalog-header button, .yrl-catalog-workspace button {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  border-color: #707E8F;
}
.yrl-catalog-workspace { background-color: #0D1117; }
.yrl-catalog-workspace label { color: #E6EDF3; }
.yrl-catalog-pane { background-color: #121922; color: #E6EDF3; }
.yrl-catalog-pane .title { font-weight: bold; color: #E6EDF3; }
.yrl-catalog-pane entry, .yrl-catalog-pane button {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  border-color: #707E8F;
}
.yrl-catalog-pane button:disabled { color: #A6B0BD; }
.yrl-catalog-pane treeview.view { background-color: #121922; color: #E6EDF3; }
.yrl-catalog-pane treeview.view:selected { background-color: #203841; color: #33E0C0; }
.yrl-catalog-pane button:focus, .yrl-catalog-pane entry:focus { border-color: #00D4AA; }
"""


def install_catalog_theme(screen):
    settings = Gtk.Settings.get_for_screen(screen)
    theme = (os.environ.get("GTK_THEME") or settings.get_property("gtk-theme-name")).lower()
    if "contrast" in theme:
        return None  # Preserve desktop-managed high contrast.
    provider = Gtk.CssProvider()
    provider.load_from_data(_NODE)
    Gtk.StyleContext.add_provider_for_screen(screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    return provider


_ICONS = {
    EntryKind.FILE: "text-x-generic-symbolic",
    EntryKind.DIRECTORY: "folder-symbolic",
    EntryKind.SYMLINK: "emblem-symbolic-link",
    EntryKind.OTHER: "unknown-symbolic",
}


class CatalogPane(Gtk.Frame):
    def __init__(self, heading, request_directory):
        super().__init__()
        self.get_style_context().add_class("yrl-catalog-pane")
        self.request_directory = request_directory
        self.catalog = None
        self.busy = False
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        self.add(body)
        title = Gtk.Label(label=heading, xalign=0)
        title.get_style_context().add_class("title")
        body.pack_start(title, False, False, 0)
        toolbar = Gtk.Box(spacing=8)
        body.pack_start(toolbar, False, False, 0)
        self.up = Gtk.Button.new_with_label("Выше")
        self.reload = Gtk.Button.new_with_label("Обновить")
        self.path = self._read_only("Текущая папка")
        toolbar.pack_start(self.up, False, False, 0)
        toolbar.pack_start(self.path, True, True, 0)
        toolbar.pack_start(self.reload, False, False, 0)

        self.model = Gtk.ListStore(str, str, str, int)
        self.view = Gtk.TreeView(model=self.model, enable_search=False, has_tooltip=True)
        self.view.get_accessible().set_name(f"{heading}: содержимое каталога")
        icon = Gtk.CellRendererPixbuf()
        name = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
        name_column = Gtk.TreeViewColumn("Имя")
        name_column.pack_start(icon, False)
        name_column.add_attribute(icon, "icon-name", 0)
        name_column.pack_start(name, True)
        name_column.add_attribute(name, "text", 1)
        name_column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        name_column.set_fixed_width(260)
        name_column.set_min_width(105)
        name_column.set_resizable(True)
        self.view.append_column(name_column)
        size_column = Gtk.TreeViewColumn("Размер", Gtk.CellRendererText(xalign=1), text=2)
        size_column.set_alignment(1.0)
        size_column.set_min_width(75)
        size_column.set_resizable(True)
        self.view.append_column(size_column)
        scroll = Gtk.ScrolledWindow()
        scroll.add(self.view)
        body.pack_start(scroll, True, True, 0)
        self.selected = self._read_only("Полный путь выбранного элемента")
        body.pack_start(self.selected, False, False, 0)

        self.up.connect("clicked", lambda *_: self._request_parent())
        self.reload.connect("clicked", lambda *_: self._request_current())
        self.view.get_selection().connect("changed", self._selection_changed)
        self.view.connect("row-activated", self._activate)
        self.view.connect("query-tooltip", self._tooltip)
        self._buttons()

    @staticmethod
    def _read_only(label):
        field = Gtk.Entry(editable=False, placeholder_text=label)
        field.get_accessible().set_name(label)
        return field

    def _buttons(self):
        self.up.set_sensitive(not self.busy and self.catalog is not None
                              and self.catalog.raw_path != b"/")
        self.reload.set_sensitive(not self.busy and self.catalog is not None)

    def set_busy(self, busy):
        self.busy = busy
        self._buttons()

    def clear(self):
        self.catalog = None
        self.model.clear()
        self.path.set_text("")
        self.selected.set_text("")
        self._buttons()

    def set_catalog(self, value):
        if not isinstance(value, RemoteCatalog):
            raise TypeError("expected local directory snapshot")
        self.catalog = None
        self.model.clear()
        for index, row in enumerate(value.entries):
            size = f"{row.size:,} Б" if row.kind is EntryKind.FILE else "—"
            self.model.append((_ICONS[row.kind], row.name, size, index))
        self.catalog = value
        self.path.set_text(value.path)
        self._selection_changed(self.view.get_selection())
        self._buttons()

    def _selection_changed(self, selection):
        model, iterator = selection.get_selected()
        text = ""
        if self.catalog is not None and iterator is not None:
            row = self.catalog.entries[model[iterator][3]]
            path = self.catalog.path
            text = path + ("" if path.endswith("/") else "/") + row.name
        self.selected.set_text(text)
        self.selected.set_position(0)

    def _request_parent(self):
        if not self.busy and self.catalog is not None and self.catalog.raw_path != b"/":
            self.request_directory(self.catalog.parent())

    def _request_current(self):
        if not self.busy and self.catalog is not None:
            self.request_directory(self.catalog.raw_path)

    def _activate(self, _view, tree_path, _column):
        if self.busy or self.catalog is None:
            return
        iterator = self.model.get_iter(tree_path)
        row = self.catalog.entries[self.model[iterator][3]]
        if row.kind is not EntryKind.DIRECTORY:
            return
        try:
            path = self.catalog.child(row)
        except CatalogError:
            return
        self.request_directory(path)

    def _tooltip(self, view, x, y, keyboard, tooltip):
        found, _, _, model, path, iterator = view.get_tooltip_context(x, y, keyboard)
        if not found:
            return False
        # Gtk's tooltip-column API parses markup; these are filenames.
        tooltip.set_text(model[iterator][1])
        view.set_tooltip_row(tooltip, path)
        return True
