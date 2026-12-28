"""The local GTK pane reads only directories explicitly opened in this session."""
from local_ui_text import t
import os
import threading

from gi.repository import Gdk, GLib, Gtk

from catalog_pane import CatalogPane
from local_catalog import LocalEntry, LocalCatalogSnapshot, read_local_catalog
from local_folder import change_local_entry, create_local_folder, valid_folder_name, FolderError, FolderExists
from local_integrity import MAX_BYTES
from local_copy_queue import MAX_FILES, MAX_TOTAL_BYTES
from local_selection import local_size_label
from local_integrity_pane import LocalIntegrityPane
from remote_catalog import CatalogError, EntryKind


class LocalCatalogPane(Gtk.Box):
    def __init__(self, window, reader=read_local_catalog, *, heading=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.window = window
        self.reader = reader
        self.generation = 0
        self.active = False
        self.closed = False
        self.pending = False
        self.root = None
        self.picker = None
        self.context_menu = None
        self.folder_dialog = None
        self.folder_creating = False
        self.catalog = CatalogPane(heading or t("На устройстве", "On device"), self.navigate, self.can_go_up, multiple=True)
        self.pack_start(self.catalog, True, True, 0)
        footer = Gtk.Box(spacing=8)
        self.pack_start(footer, False, False, 0)
        self.choose = Gtk.Button.new_with_label(t("Выбрать папку…", "Choose folder…"))
        self.choose.connect("clicked", self.open_picker)
        footer.pack_start(self.choose, False, False, 0)
        self.clear_selection = Gtk.Button.new_with_label(t("Снять выбор", "Clear selection"))
        self.clear_selection.set_sensitive(False)
        selection = self.catalog.view.get_selection()
        self.clear_selection.connect("clicked", lambda *_: selection.unselect_all())
        selection.connect("changed", lambda selected: self.clear_selection.set_sensitive(
            selected.count_selected_rows() > 0))
        footer.pack_start(self.clear_selection, False, False, 0)
        self.note = Gtk.Label(xalign=0, wrap=True)
        self.pack_start(self.note, False, False, 0)
        self.integrity = LocalIntegrityPane()
        self.integrity_expander = Gtk.Expander(label=t("Дополнительно · SHA-256", "Advanced · SHA-256"))
        self.integrity_expander.set_expanded(False)
        self.integrity_expander.get_accessible().set_name(t("Дополнительная проверка SHA-256", "Advanced SHA-256 verification"))
        self.integrity_expander.set_tooltip_text(t("Раскрыть проверку целостности; чтение начинается только по кнопке SHA-256.", "Expand integrity verification; reading starts only with the SHA-256 button."))
        self.integrity_expander.add(self.integrity)
        # GTK show_all can otherwise map the collapsed child. Make its actual
        # visibility/focusability follow the expansion state explicitly.
        self.integrity.show_all()
        self.integrity.set_no_show_all(True)
        self.integrity.hide()
        self.integrity_expander.connect("notify::expanded", self._integrity_expanded)
        self.pack_start(self.integrity_expander, False, False, 0)
        selection.connect("changed", self._integrity_selection)
        self.catalog.view.connect("key-press-event", self._local_key)
        self.catalog.view.connect("button-press-event", self._local_context_click)
        self.catalog.view.connect("popup-menu", self._local_context_keyboard)
        self.connect("destroy", self._destroyed)
        self.reset(False)

    def _destroyed(self, *_):
        self.closed = True
        self._dismiss_context()
        if self.folder_dialog is not None:
            self.folder_dialog.destroy()
            self.folder_dialog = None
        self.generation += 1
        self.active = False
        if self.picker is not None:
            picker, self.picker = self.picker, None
            picker.destroy()
        self.integrity.select(None)

    def _copyable_visible_paths(self):
        snapshot=self.catalog.catalog
        if snapshot is None:return ()
        paths=[]
        for row in self.catalog.view.get_model():
            entry=snapshot.entries[row[3]]
            if isinstance(entry,LocalEntry) and entry.kind is EntryKind.FILE and 0<=entry.size<=MAX_BYTES:
                paths.append(row.path)
        return tuple(paths)

    def _local_action(self, action):
        """Use existing local controls only; no automatic file read, copy or transfer."""
        if self.closed or not self.active or self.pending or self.catalog.catalog is None:
            return False
        selection = self.catalog.view.get_selection()
        if action == "select_all":
            selection.select_all()
        elif action == "select_files":
            paths=self._copyable_visible_paths()
            if not paths:return False
            if len(paths)>MAX_FILES:
                self.note.set_text(t(f"Более {MAX_FILES} подходящих файлов. Уточните поиск; выбор не изменён.",
                                     f"More than {MAX_FILES} eligible files. Refine search; selection unchanged."))
                return True
            model = self.catalog.view.get_model()
            total = sum(self.catalog.catalog.entries[model[model.get_iter(path)][3]].size for path in paths)
            if total > MAX_TOTAL_BYTES:
                limit = local_size_label(MAX_TOTAL_BYTES)
                self.note.set_text(t(f"Общий размер превышает {limit}. Уточните поиск; выбор не изменён.",
                                     f"Total size exceeds {limit}. Refine search; selection unchanged."))
                return True
            selection.unselect_all()
            for path in paths:selection.select_path(path)
            self.note.set_text(t(f"Выбрано подходящих файлов: {len(paths)}. Копирование не начато.",
                                 f"Eligible files selected: {len(paths)}. Copy not started."))
        elif action == "new_folder":
            return self.open_new_folder()
        elif action in ("rename", "delete", "move", "properties"):
            return self.open_entry_action(action)
        elif action == "clear":
            selection.unselect_all()
        elif action == "find":
            self.catalog.search.grab_focus()
        elif action == "refresh" and self.catalog.reload.get_sensitive():
            self.catalog.reload.emit("clicked")
        elif action == "up" and self.catalog.up.get_sensitive():
            self.catalog.up.emit("clicked")
        else:
            return False
        return True

    def _local_key(self, _view, event):
        modifiers = event.state & Gtk.accelerator_get_default_mod_mask()
        matches = {
            (Gdk.KEY_a, Gdk.ModifierType.CONTROL_MASK): "select_all",
            (Gdk.KEY_a, Gdk.ModifierType.CONTROL_MASK|Gdk.ModifierType.SHIFT_MASK): "select_files",
            (Gdk.KEY_f, Gdk.ModifierType.CONTROL_MASK): "find",
            (Gdk.KEY_n, Gdk.ModifierType.CONTROL_MASK|Gdk.ModifierType.SHIFT_MASK): "new_folder",
            (Gdk.KEY_Escape, 0): "clear",
            (Gdk.KEY_F5, 0): "refresh",
            (Gdk.KEY_F2, 0): "rename",
            (Gdk.KEY_Delete, 0): "delete",
            (Gdk.KEY_Up, Gdk.ModifierType.MOD1_MASK): "up",
        }
        action = matches.get((Gdk.keyval_to_lower(event.keyval), modifiers))
        return self._local_action(action) if action else False

    def _dismiss_context(self):
        if self.context_menu is not None:
            menu, self.context_menu = self.context_menu, None
            menu.destroy()

    def _local_menu(self):
        self._dismiss_context()
        menu = Gtk.Menu()
        menu.get_style_context().add_class("yrl-local-context")
        self.context_menu = menu
        def cleared(widget):
            if self.context_menu is widget:
                self.context_menu = None
        menu.connect("destroy", cleared)
        row = self.selected_entry()
        rows = (
            (t("Выбрать всё (Ctrl+A)", "Select all (Ctrl+A)"), "select_all", bool(len(self.catalog.view.get_model()))),
            (t("Снять выбор (Esc)", "Clear selection (Esc)"), "clear", self.clear_selection.get_sensitive()),
            (t("Найти (Ctrl+F)", "Find (Ctrl+F)"), "find", True),
            (t("Новая локальная папка (Ctrl+Shift+N)", "New local folder (Ctrl+Shift+N)"), "new_folder", isinstance(self.catalog.catalog, LocalCatalogSnapshot)),
            (t("Переименовать (F2)", "Rename (F2)"), "rename", row is not None),
            (t("Переместить в панель назначения…", "Move to destination pane…"), "move", row is not None and self.move_destination() is not None),
            (t("Удалить… (Delete)", "Delete… (Delete)"), "delete", row is not None),
            (t("Свойства", "Properties"), "properties", row is not None),
            (t("Обновить (F5)", "Refresh (F5)"), "refresh", self.catalog.reload.get_sensitive()),
            (t("На уровень выше (Alt+↑)", "Parent folder (Alt+↑)"), "up", self.catalog.up.get_sensitive()),
            (t("Выбрать файлы в пределах лимита (Ctrl+Shift+A)", "Select files within limit (Ctrl+Shift+A)"), "select_files", bool(self._copyable_visible_paths())),
        )
        allowed = self.active and not self.closed and not self.pending and self.catalog.catalog is not None
        for label, action, enabled in rows:
            item = Gtk.MenuItem.new_with_label(label)
            item.set_sensitive(allowed and enabled)
            item.connect("activate", lambda _item, action=action: self._local_action(action))
            menu.append(item)
        menu.connect("selection-done", lambda widget: widget.destroy())
        menu.show_all()
        return menu

    def _local_context_click(self, view, event):
        if event.button != 3 or self.closed or not self.active or self.pending or self.catalog.catalog is None:
            return False
        # Preserve a multi-selection when clicking one of its rows.
        target = view.get_path_at_pos(int(event.x), int(event.y))
        selection = view.get_selection()
        if target is not None and not selection.path_is_selected(target[0]):
            selection.unselect_all()
            selection.select_path(target[0])
        self._local_menu().popup_at_pointer(event)
        return True

    def _local_context_keyboard(self, view):
        if self.closed or not self.active or self.pending or self.catalog.catalog is None:
            return False
        self._local_menu().popup_at_widget(view, Gdk.Gravity.SOUTH_WEST, Gdk.Gravity.NORTH_WEST, None)
        return True

    def selected_regular_files(self):
        if self.closed or not self.active or self.pending:
            return None
        snapshot = self.catalog.catalog
        model, paths = self.catalog.view.get_selection().get_selected_rows()
        if snapshot is None or not 1 <= len(paths) <= MAX_FILES:
            return None
        rows = []
        total = 0
        for selected in paths:
            row = snapshot.entries[model[model.get_iter(selected)][3]]
            if not isinstance(row, LocalEntry) or row.kind is not EntryKind.FILE or not 0 <= row.size <= MAX_BYTES:
                return None
            total += row.size
            if total > MAX_TOTAL_BYTES:
                return None
            try:
                rows.append((snapshot.child(row), row.size, row.stamp))
            except CatalogError:
                return None
        return tuple(rows)

    def selected_regular(self):
        rows = self.selected_regular_files()
        return rows[0] if rows is not None and len(rows) == 1 else None

    def selected_entry(self):
        snapshot = self.catalog.catalog
        model, paths = self.catalog.view.get_selection().get_selected_rows()
        if not isinstance(snapshot, LocalCatalogSnapshot) or len(paths) != 1:
            return None
        row = snapshot.entries[model[model.get_iter(paths[0])][3]]
        return row if isinstance(row, LocalEntry) and row.kind in (EntryKind.FILE, EntryKind.DIRECTORY) else None

    def move_destination(self):
        pane = getattr(self.window, "destination_pane", None)
        if pane is None or pane is self or pane.pending or not pane.active:
            return None
        snapshot = pane.catalog.catalog
        if isinstance(snapshot, LocalCatalogSnapshot) and snapshot.raw_path != self.catalog.catalog.raw_path:
            return pane
        return None

    def open_entry_action(self, action):
        from remote_catalog import display_bytes
        snapshot, row = self.catalog.catalog, self.selected_entry()
        if row is None or self.folder_dialog is not None:
            return False
        target = self.move_destination() if action == "move" else None
        if action == "move" and target is None:
            return False
        destination = target.catalog.catalog if target is not None else snapshot
        text = display_bytes(row.raw_name)
        titles = {"rename": t("Переименовать", "Rename"), "delete": t("Удалить", "Delete"),
                  "move": t("Переместить", "Move"), "properties": t("Свойства", "Properties")}
        dialog = Gtk.Dialog(title=titles[action], transient_for=self.window, modal=True, destroy_with_parent=True)
        self.folder_dialog = dialog
        area = dialog.get_content_area()
        area.set_border_width(12)
        name = None
        if action == "rename":
            name = Gtk.Entry(activates_default=True)
            try:
                name.set_text(row.raw_name.decode("utf-8"))
            except UnicodeDecodeError:
                pass
            area.add(name)
        elif action == "properties":
            text = (f"{snapshot.path}\n{text}\n" + local_size_label(row.size) +
                    f"\n{t('Права', 'Mode')} {row.mode:04o}")
        elif action == "delete":
            text += "\n" + t("Удаление без корзины. Папка должна быть пустой.", "Permanent deletion. A folder must be empty.")
        elif action == "move":
            text += "\n→ " + destination.path
        area.add(Gtk.Label(label=text, selectable=True, wrap=True, xalign=0))
        dialog.add_button(t("Закрыть", "Close") if action == "properties" else t("Отмена", "Cancel"), Gtk.ResponseType.CANCEL)
        if action != "properties":
            dialog.add_button(titles[action], Gtk.ResponseType.OK)
        dialog.show_all()
        try:
            agreed = dialog.run() == Gtk.ResponseType.OK
            value = name.get_text() if name is not None else None
        finally:
            self.folder_dialog = None
            dialog.destroy()
        if (not agreed or self.closed or self.pending or self.catalog.catalog is not snapshot
                or self.selected_entry() != row or (target is not None and target.catalog.catalog is not destination)):
            return True
        self.pending = self.folder_creating = True
        self.catalog.set_busy(True)
        self.choose.set_sensitive(False)

        def finish(result):
            self.pending = self.folder_creating = False
            if self.closed:
                return
            self.catalog.set_busy(False)
            self.choose.set_sensitive(True)
            labels = {"changed": t("Операция завершена.", "Operation complete."),
                      "exists": t("Имя уже занято.", "Name already exists."),
                      "refused": t("Операция отклонена. Проверьте выбор, права и файловую систему.", "Operation refused. Check selection, permissions and filesystem."),
                      "unconfirmed": t("Итог не подтверждён. Обновите список перед повтором.", "Outcome unconfirmed. Refresh before retrying.")}
            if self.catalog.catalog is snapshot:
                self._read(snapshot.raw_path, replace_root=False, after_note=labels[result])
            if target is not None and not target.closed and target.catalog.catalog is destination:
                target._read(destination.raw_path, replace_root=False)

        def worker():
            try:
                result = change_local_entry(snapshot, row, None if action == "delete" else destination, value).status
            except FolderError:
                result = "refused"
            GLib.idle_add(finish, result)

        try:
            threading.Thread(target=worker, name="yrl-local-entry", daemon=False).start()
        except RuntimeError:
            finish("refused")
        return True

    def _integrity_expanded(self, expander, _property):
        # Never hide the ongoing read/cancel controls. Expanding alone does not
        # read the file, and neither collapsing nor moving focus clears results.
        if self.closed:
            return
        if not expander.get_expanded() and self.integrity.job is not None:
            expander.set_expanded(True)
            return
        self.integrity.set_visible(expander.get_expanded())

    def _integrity_selection(self, _selection):
        if not self.closed:
            self.integrity.select(self.selected_regular())

    def can_go_up(self, path):
        return self.root is not None and path != self.root

    def reset(self, active):
        if self.closed:
            return
        self._dismiss_context()
        self.generation += 1
        self.active = active
        self.integrity.select(None)
        self.root = None
        if self.picker is not None:
            picker, self.picker = self.picker, None
            picker.destroy()
        if self.folder_dialog is not None:
            dialog, self.folder_dialog = self.folder_dialog, None
            dialog.destroy()
        self.catalog.clear()
        self._empty()

    def _empty(self):
        self.catalog.set_busy(self.pending)
        self.choose.set_sensitive(self.active and not self.pending)
        self.note.set_text(t("Папка не выбрана", "No folder selected"))

    def open_new_folder(self):
        snapshot = self.catalog.catalog
        if (self.closed or not self.active or self.pending or self.folder_dialog is not None
                or self.picker is not None or not isinstance(snapshot, LocalCatalogSnapshot)):
            return False
        generation = self.generation
        dialog = Gtk.Dialog(title=t("Новая локальная папка", "New local folder"),
                            transient_for=self.window, modal=True, destroy_with_parent=True)
        self.folder_dialog = dialog
        dialog.get_style_context().add_class("yrl-main-surface")
        body = dialog.get_content_area()
        body.get_style_context().add_class("yrl-catalog-pane")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        body.pack_start(box, True, True, 0)
        box.pack_start(Gtk.Label(label=t("Родительская папка:", "Parent folder:"), xalign=0), False, False, 0)
        path = Gtk.Entry(editable=False, text=snapshot.path, width_chars=40)
        path.set_tooltip_text(snapshot.path)
        path.get_accessible().set_name(t("Родительская папка", "Parent folder"))
        box.pack_start(path, False, False, 0)
        name = Gtk.Entry(placeholder_text=t("Имя новой папки", "New folder name"), activates_default=True)
        name.get_accessible().set_name(t("Имя новой папки", "New folder name"))
        box.pack_start(name, False, False, 0)
        hint = Gtk.Label(label=t("Создаётся одна папка. Существующие имена не заменяются.",
                                 "Creates one folder. Existing names are not replaced."), xalign=0, wrap=True)
        box.pack_start(hint, False, False, 0)
        dialog.add_button(t("Отмена", "Cancel"), Gtk.ResponseType.CANCEL)
        confirm = dialog.add_button(t("Создать папку", "Create folder"), Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.OK)
        def validate(*_):
            try:
                valid_folder_name(name.get_text())
                confirm.set_sensitive(True)
            except FolderError:
                confirm.set_sensitive(False)
        name.connect("changed", validate)
        validate()
        dialog.show_all()
        name.grab_focus()
        try:
            response = dialog.run()
            value = name.get_text() if response == Gtk.ResponseType.OK else None
        finally:
            if self.folder_dialog is dialog:
                self.folder_dialog = None
                dialog.destroy()
        if (value is None or self.closed or not self.active or self.pending
                or generation != self.generation or self.catalog.catalog is not snapshot):
            return True
        try:
            valid_folder_name(value)
        except FolderError:
            return True
        self.pending = self.folder_creating = True
        self.catalog.set_busy(True)
        self.choose.set_sensitive(False)
        self.note.set_text(t("Создание локальной папки…", "Creating local folder…"))
        def create():
            try:
                result = create_local_folder(snapshot, value).status
            except FolderExists:
                result = "exists"
            except FolderError:
                result = "refused"
            except Exception:
                result = "unconfirmed"
            GLib.idle_add(self._folder_finished, generation, snapshot, result)
        try:
            threading.Thread(target=create, name="yrl-local-folder", daemon=False).start()
        except RuntimeError:
            self._folder_finished(generation, snapshot, "refused")
        return True

    def _folder_finished(self, generation, snapshot, result):
        self.pending = self.folder_creating = False
        if self.closed:
            return GLib.SOURCE_REMOVE
        if generation != self.generation or not self.active or self.catalog.catalog is not snapshot:
            self._empty()
            return GLib.SOURCE_REMOVE
        statuses = {
            "created": t("Папка создана.", "Folder created."),
            "unconfirmed": t("Создание без подтверждения. Проверьте папку; повтор не выполняется.",
                              "Creation unconfirmed. Inspect the folder; no automatic retry."),
            "exists": t("Имя уже существует. Ничего не заменено.", "Name already exists. Nothing replaced."),
            "refused": t("Не удалось создать папку.", "Could not create folder."),
        }
        note = statuses[result]
        self.catalog.set_busy(False)
        self.choose.set_sensitive(True)
        if result == "created":
            self._read(snapshot.raw_path, replace_root=False, after_note=note)
        else:
            self.note.set_text(note)
        return GLib.SOURCE_REMOVE

    def open_picker(self, *_):
        if self.closed or not self.active or self.pending or self.picker is not None:
            return
        picker = Gtk.FileChooserNative.new(t("Выберите локальную папку", "Choose local folder"), self.window,
                                           Gtk.FileChooserAction.SELECT_FOLDER, t("Открыть", "Open"), t("Отмена", "Cancel"))
        self.picker = picker
        picker.set_local_only(True)
        picker.set_modal(True)
        picker.connect("response", self.picker_response)
        picker.show()

    def picker_response(self, picker, response):
        if self.closed or picker is not self.picker:
            return
        path = picker.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        self.picker = None
        picker.destroy()
        if path is not None:
            self._read(os.fsencode(path), replace_root=True)

    def navigate(self, path):
        if self.root is not None and (path == self.root or path.startswith(self.root.rstrip(b"/") + b"/")):
            self._read(path, replace_root=False)

    def refresh_saved_file(self, path):
        # Refresh only the folder already visible, not the save chooser's path.
        current = self.catalog.catalog
        if current is not None and current.raw_path == os.path.dirname(path):
            self.navigate(current.raw_path)

    def _read(self, path, *, replace_root, after_note=""):
        if self.closed or not self.active or self.pending:
            return
        self._dismiss_context()
        generation = self.generation
        self.pending = True
        self.integrity.select(None)
        self.catalog.set_busy(True)
        self.choose.set_sensitive(False)
        self.note.set_text(t("Чтение папки…", "Reading folder…"))

        def read():
            try:
                value = self.reader(path)
            except CatalogError as error:
                value = error
            GLib.idle_add(self._finished, generation, value, replace_root, after_note)

        try:
            threading.Thread(target=read, name="yrl-local-catalog", daemon=True).start()
        except RuntimeError:
            self._finished(generation, CatalogError("local directory not available"), replace_root, after_note)

    def _finished(self, generation, value, replace_root, after_note=""):
        self.pending = False
        if self.closed:
            return GLib.SOURCE_REMOVE
        if generation != self.generation or not self.active:
            self._empty()
        else:
            self.catalog.set_busy(False)
            self.choose.set_sensitive(True)
            if isinstance(value, CatalogError):
                self.note.set_text((after_note+" " if after_note else "")+t("Папка недоступна или превышен лимит списка", "Folder unavailable or listing limit exceeded"))
            else:
                if replace_root:
                    self.root = value.raw_path
                self.catalog.set_catalog(value)
                self.note.set_text((after_note+" " if after_note else "")+t(f"Элементов: {len(value.entries)} · метаданные", f"Items: {len(value.entries)} · metadata"))
        return GLib.SOURCE_REMOVE
