"""Native GTK file pane. Reads are requested from an injected controller."""
from local_ui_text import presentation_css, t
import os
from gi.repository import Gtk, Pango

from remote_catalog import CatalogError, EntryKind, RemoteCatalog
from local_selection import (local_modified_label, local_order, local_size_label,
                             matches_display_name, search_key, selection_summary)

_NODE = b"""
.yrl-catalog-header {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  box-shadow: none; border-color: #707E8F;
}
.yrl-catalog-header label { color: #E6EDF3; }
.yrl-brand-tile { background-color: #111827; border-radius: 6px; }
.yrl-catalog-header button, .yrl-catalog-workspace button {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  border-color: #707E8F;
}
.yrl-catalog-workspace { background-color: #0D1117; }
.yrl-main-surface, .yrl-connection-workspace, .yrl-connection-workspace viewport {
  background-color: #0D1117; color: #E6EDF3;
}
.yrl-connection-workspace label { color: #E6EDF3; }
.yrl-connection-workspace entry, .yrl-connection-workspace button {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  border-color: #707E8F; box-shadow: none;
}
.yrl-connection-workspace entry placeholder { color: #A6B0BD; }
.yrl-connection-workspace button:disabled, .yrl-connection-workspace entry:disabled { color: #A6B0BD; }
.yrl-connection-workspace entry:focus, .yrl-connection-workspace button:focus { border-color: #00D4AA; }

.yrl-catalog-workspace label { color: #E6EDF3; }
.yrl-catalog-pane { background-color: #121922; color: #E6EDF3; }
.yrl-catalog-pane .title { font-weight: bold; color: #E6EDF3; }
.yrl-catalog-pane entry, .yrl-catalog-pane button {
  background-image: none; background-color: #161B22; color: #E6EDF3;
  border-color: #707E8F;
}
.yrl-catalog-pane button:disabled { color: #A6B0BD; }
.yrl-catalog-pane checkbutton { color: #E6EDF3; }
.yrl-catalog-pane checkbutton check { background-image: none; background-color: #161B22; border-color: #707E8F; color: #33E0C0; }
.yrl-catalog-pane checkbutton:focus check, .yrl-catalog-pane checkbutton check:checked { border-color: #00D4AA; }
.yrl-catalog-pane checkbutton:disabled, .yrl-catalog-pane checkbutton check:disabled { color: #A6B0BD; }
.yrl-catalog-pane treeview.view { background-color: #121922; color: #E6EDF3; }
.yrl-catalog-pane treeview.view:selected { background-color: #203841; color: #33E0C0; }
.yrl-catalog-pane button:focus, .yrl-catalog-pane entry:focus { border-color: #00D4AA; }
menu.yrl-local-context { background-image: none; background-color: #161B22; border-color: #707E8F; }
menu.yrl-local-context menuitem { background-image: none; background-color: #161B22; color: #E6EDF3; }
menu.yrl-local-context menuitem label { color: #E6EDF3; }
menu.yrl-local-context menuitem:hover, menu.yrl-local-context menuitem:focus { background-color: #203841; }
menu.yrl-local-context menuitem:hover label, menu.yrl-local-context menuitem:focus label { color: #33E0C0; }
menu.yrl-local-context menuitem:disabled label { color: #A6B0BD; }
progressbar.yrl-download-progress, progressbar.yrl-download-progress text,
progressbar.yrl-local-integrity-progress, progressbar.yrl-local-integrity-progress text { color: #E6EDF3; }
progressbar.yrl-download-progress trough, progressbar.yrl-local-integrity-progress trough {
  background-image: none; background-color: #304152; border-color: #627285;
}
progressbar.yrl-download-progress progress, progressbar.yrl-local-integrity-progress progress {
  background-image: none; background-color: #00D4AA; border-color: #00D4AA;
}
"""


def install_catalog_theme(screen):
    settings = Gtk.Settings.get_for_screen(screen)
    theme = (os.environ.get("GTK_THEME") or settings.get_property("gtk-theme-name")).lower()
    if "contrast" in theme:
        return None  # Preserve desktop-managed high contrast.
    provider = Gtk.CssProvider()
    provider.load_from_data(presentation_css(_NODE))
    Gtk.StyleContext.add_provider_for_screen(screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    return provider


_ICONS = {
    EntryKind.FILE: "text-x-generic-symbolic",
    EntryKind.DIRECTORY: "folder-symbolic",
    EntryKind.SYMLINK: "emblem-symbolic-link",
    EntryKind.OTHER: "unknown-symbolic",
}


class CatalogPane(Gtk.Frame):
    def __init__(self, heading, request_directory, can_go_up=lambda path: path != b"/", *, multiple=False):
        super().__init__()
        self.get_style_context().add_class("yrl-catalog-pane")
        self.request_directory = request_directory
        self.can_go_up = can_go_up
        self.catalog = None
        self.busy = False
        self.multiple = multiple
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        self.add(body)
        title = Gtk.Label(label=heading, xalign=0)
        title.get_style_context().add_class("title")
        body.pack_start(title, False, False, 0)
        toolbar = Gtk.Box(spacing=8)
        body.pack_start(toolbar, False, False, 0)
        self.up = Gtk.Button.new_with_label(t("Выше", "Up"))
        self.reload = Gtk.Button.new_with_label(t("Обновить", "Refresh"))
        self.path = self._read_only(t("Текущая папка", "Current folder"))
        toolbar.pack_start(self.up, False, False, 0)
        toolbar.pack_start(self.path, True, True, 0)
        toolbar.pack_start(self.reload, False, False, 0)

        self.model = Gtk.ListStore(str, str, str, int, str) if multiple else Gtk.ListStore(str, str, str, int)
        self.sort_field = None
        self.sort_descending = False
        self.sort_columns = {}
        self.search = None
        self.search_count = None
        self.filter_model = None
        self.query_key = ""
        if multiple:
            self.filter_model = self.model.filter_new()
            self.filter_model.set_visible_func(self._visible)
            search_row = Gtk.Box(spacing=8)
            self.search = Gtk.SearchEntry(placeholder_text=t("Найти имя в локальном списке", "Find name in local listing"))
            self.search.get_accessible().set_name(t("Поиск по локальным именам", "Search local names"))
            search_row.pack_start(self.search, True, True, 0)
            self.search_count = Gtk.Label(xalign=0)
            search_row.pack_start(self.search_count, False, False, 0)
            body.pack_start(search_row, False, False, 0)
        displayed = self.filter_model if self.filter_model is not None else self.model
        self.view = Gtk.TreeView(model=displayed, enable_search=False, has_tooltip=True)
        if multiple:
            self.view.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        self.view.get_accessible().set_name(t(f"{heading}: содержимое каталога", f"{heading}: directory contents"))
        icon = Gtk.CellRendererPixbuf()
        name = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
        name_column = Gtk.TreeViewColumn(t("Имя", "Name"))
        name_column.pack_start(icon, False)
        name_column.add_attribute(icon, "icon-name", 0)
        name_column.pack_start(name, True)
        name_column.add_attribute(name, "text", 1)
        name_column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        name_column.set_fixed_width(220 if multiple else 260)
        name_column.set_min_width(105)
        name_column.set_resizable(True)
        self.view.append_column(name_column)
        size_column = Gtk.TreeViewColumn(t("Размер", "Size"), Gtk.CellRendererText(xalign=1), text=2)
        size_column.set_alignment(1.0)
        size_column.set_min_width(75)
        size_column.set_resizable(True)
        self.view.append_column(size_column)
        if multiple:
            modified_column = Gtk.TreeViewColumn(t("Изменён (UTC)", "Modified (UTC)"), Gtk.CellRendererText(), text=4)
            modified_column.set_resizable(True)
            modified_column.set_min_width(135)
            self.view.append_column(modified_column)
            self.sort_columns = {"name": name_column, "size": size_column, "modified": modified_column}
            for field, column in self.sort_columns.items():
                column.set_clickable(True)
                column.connect("clicked", self._sort_local, field)
        scroll = Gtk.ScrolledWindow()
        scroll.add(self.view)
        body.pack_start(scroll, True, True, 0)
        self.selected = self._read_only(t("Выбор локальных элементов", "Selected local items") if multiple else t("Полный путь выбранного элемента", "Full path of selected item"))
        body.pack_start(self.selected, False, False, 0)

        self.up.connect("clicked", lambda *_: self._request_parent())
        self.reload.connect("clicked", lambda *_: self._request_current())
        self.view.get_selection().connect("changed", self._selection_changed)
        self.view.connect("row-activated", self._activate)
        self.view.connect("query-tooltip", self._tooltip)
        if self.search is not None:
            self.search.connect("changed", self._filter_changed)
            self._update_search_count()
        self._buttons()

    @staticmethod
    def _read_only(label):
        field = Gtk.Entry(editable=False, placeholder_text=label)
        field.get_accessible().set_name(label)
        return field

    def _visible(self, model, iterator, *_):
        return matches_display_name(model[iterator][1], self.query_key)

    def _update_search_count(self):
        if self.filter_model is not None and self.search_count is not None:
            self.search_count.set_text(t(f"{self.filter_model.iter_n_children(None)} из {len(self.model)}", f"{self.filter_model.iter_n_children(None)} of {len(self.model)}"))

    def _filter_changed(self, *_):
        if self.search is None or self.filter_model is None:
            return
        # A filtered view path is not a source-list index. Clear selections
        # before refiltering so no prior selection or digest survives.
        self.view.get_selection().unselect_all()
        self.query_key = search_key(self.search.get_text())
        self.filter_model.refilter()
        self._update_search_count()

    def _reset_filter(self):
        if self.search is not None:
            self.search.set_text("")
            self.query_key = ""
            self.filter_model.refilter()
            self._update_search_count()

    def _buttons(self):
        self.up.set_sensitive(not self.busy and self.catalog is not None
                              and self.can_go_up(self.catalog.raw_path))
        self.reload.set_sensitive(not self.busy and self.catalog is not None)
        if self.search is not None:
            self.search.set_sensitive(not self.busy and self.catalog is not None)

    def set_busy(self, busy):
        self.busy = busy
        if self.multiple and busy:
            self.view.get_selection().unselect_all()
        self._buttons()

    def clear(self):
        self.catalog = None
        self.model.clear()
        self._reset_filter()
        self.path.set_text("")
        self.selected.set_text("")
        if self.multiple:
            self.path.set_tooltip_text(None);self.selected.set_tooltip_text(None)
        self._buttons()

    def set_catalog(self, value):
        if not isinstance(value, RemoteCatalog):
            raise TypeError("expected local directory snapshot")
        self.catalog = None
        self.model.clear()
        self._reset_filter()
        self._populate(value)
        self.catalog = value
        self._update_search_count()
        self.path.set_text(value.path)
        if self.multiple:
            self.path.set_position(0);self.path.set_tooltip_text(value.path)
        self._selection_changed(self.view.get_selection())
        self._buttons()

    def _populate(self, value):
        indexes = (local_order(value.entries, self.sort_field, self.sort_descending)
                   if self.multiple and self.sort_field else range(len(value.entries)))
        for index in indexes:
            row = value.entries[index]
            if self.multiple:
                size = local_size_label(row.size) if row.kind is EntryKind.FILE else "—"
                self.model.append((_ICONS[row.kind], row.name, size, index, local_modified_label(row.modified)))
            else:
                size = t(f"{row.size:,} Б", f"{row.size:,} B") if row.kind is EntryKind.FILE else "—"
                self.model.append((_ICONS[row.kind], row.name, size, index))

    def _sort_local(self, _column, field):
        if not self.multiple or self.busy or self.catalog is None:
            return
        self.sort_descending = not self.sort_descending if self.sort_field == field else False
        self.sort_field = field
        # Keep the query, discard old selection/digest; use only the already
        # displayed metadata, never fetch a new directory or open a file.
        self.view.get_selection().unselect_all()
        self.model.clear()
        self._populate(self.catalog)
        for name, column in self.sort_columns.items():
            column.set_sort_indicator(name == field)
            if name == field:
                column.set_sort_order(Gtk.SortType.DESCENDING if self.sort_descending else Gtk.SortType.ASCENDING)
        self._update_search_count()

    def _selection_changed(self, selection):
        text = ""
        if self.catalog is not None:
            if self.multiple:
                model, paths = selection.get_selected_rows()
                rows = [self.catalog.entries[model[model.get_iter(path)][3]] for path in paths]
            else:
                model, iterator = selection.get_selected()
                rows = [self.catalog.entries[model[iterator][3]]] if iterator is not None else []
            if len(rows) == 1:
                path = self.catalog.path
                text = path + ("" if path.endswith("/") else "/") + rows[0].name
            elif self.multiple:
                text = selection_summary(rows)
        self.selected.set_text(text)
        self.selected.set_position(0)
        if self.multiple:self.selected.set_tooltip_text(text or None)

    def _request_parent(self):
        if not self.busy and self.catalog is not None and self.can_go_up(self.catalog.raw_path):
            self.request_directory(self.catalog.parent())

    def _request_current(self):
        if not self.busy and self.catalog is not None:
            self.request_directory(self.catalog.raw_path)

    def _activate(self, _view, tree_path, _column):
        if self.busy or self.catalog is None:
            return
        # The local view may be filtered; recover the original snapshot's row
        # from its stable index column. The server view remains unfiltered.
        model = self.view.get_model()
        iterator = model.get_iter(tree_path)
        row = self.catalog.entries[model[iterator][3]]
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
        text = model[iterator][1]
        if self.multiple and self.catalog is not None:
            row = self.catalog.entries[model[iterator][3]]
            if row.kind is EntryKind.FILE:
                text += "\n" + t(f"{row.size:,} Б", f"{row.size:,} B")
        tooltip.set_text(text)
        view.set_tooltip_row(tooltip, path)
        return True
