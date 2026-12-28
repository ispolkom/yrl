"""Standalone offline local file view. No session or remote catalog/transfer."""
from local_ui_text import t
import os

from gi.repository import GdkPixbuf, GLib, Gtk

from local_catalog_pane import LocalCatalogPane
from local_copy_dialog import LocalCopyDialog
from local_copy import CopyError
from local_copy_queue import State, plan
from local_copy_queue_dialog import LocalCopyQueueDialog


class LocalFilesWindow(Gtk.Window):
    def __init__(self, parent, logo):
        super().__init__(title=t("YANDI Remote Link · Файлы на устройстве", "YANDI Remote Link · On-device files"))
        self.set_transient_for(parent)
        self.get_style_context().add_class("yrl-main-surface")
        self.set_destroy_with_parent(True)
        self.set_default_size(820, 620)
        self.set_icon_from_file(str(logo))
        header = Gtk.HeaderBar(title="YANDI Remote Link", subtitle=t("Файлы на устройстве · без подключения", "On-device files · offline"),
                               show_close_button=True)
        header.get_style_context().add_class("yrl-catalog-header")
        # Keep the original white/gold mark legible on either palette.
        emblem = Gtk.EventBox()
        emblem.get_style_context().add_class("yrl-brand-tile")
        emblem.add(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(logo), 36, 36, True)))
        header.pack_start(emblem)
        self.set_titlebar(header)
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        page.get_style_context().add_class("yrl-catalog-workspace")
        self.add(page)
        self.notice = Gtk.Label(label=t("Только локальные операции. Сетевая передача недоступна.", "Local operations only. Network transfer unavailable."),
                                xalign=0, wrap=True)
        page.pack_start(self.notice, False, False, 0)
        # Both panels are explicitly opened local directories; no automatic
        # browsing and no network path. Only the source selection drives copy.
        self.pane = LocalCatalogPane(self, heading=t("Источник · на устройстве", "Source · on device"))
        self.destination_pane = LocalCatalogPane(self, heading=t("Назначение · на устройстве", "Destination · on device"))
        for pane in (self.pane,self.destination_pane):pane.catalog.sort_columns["name"].set_fixed_width(155)
        self.split = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self.split.pack1(self.pane, resize=True, shrink=True)
        self.split.pack2(self.destination_pane, resize=True, shrink=True)
        self.split.set_position(390)
        self.split_clamp_pending=False;self.split_balance_pending=False
        self.split.connect("size-allocate",self._schedule_split_clamp)
        self.split.connect("notify::position",self._schedule_split_clamp)
        self.tabs=Gtk.Stack(hhomogeneous=False,vhomogeneous=False)
        self.tab_switcher=Gtk.StackSwitcher(stack=self.tabs)
        self.tab_switcher.set_halign(Gtk.Align.CENTER)
        compact=Gtk.Box(orientation=Gtk.Orientation.VERTICAL,spacing=6)
        compact.pack_start(self.tab_switcher,False,False,0);compact.pack_start(self.tabs,True,True,0)
        self.layout=Gtk.Stack(hhomogeneous=False,vhomogeneous=False)
        self.layout.add_named(self.split,"wide");self.layout.add_named(compact,"compact")
        self.layout_mode="wide";self.layout_pending=False;self.layout_width=0
        self.layout.set_visible_child_name("wide")
        page.pack_start(self.layout,True,True,0)
        page.connect("size-allocate",self._layout_allocated)
        self.pane.reset(True);self.destination_pane.reset(True)
        self.picker = None
        self.copy_dialog = None
        self.queue_dialog = None
        self.copy_button = Gtk.Button.new_with_label(t("Копировать локально…", "Copy locally…"))
        self.copy_button.set_halign(Gtk.Align.START)
        self.copy_button.set_sensitive(False)
        self.copy_button.get_accessible().set_name(t("Копировать один локальный файл в новое имя", "Copy one local file to a new name"))
        self.copy_button.connect("clicked", self.choose_destination)
        self.pane.catalog.view.get_selection().connect("changed", lambda *_: self._copy_available())
        controls = Gtk.Box(spacing=8)
        controls.pack_start(self.copy_button, False, False, 0)
        self.queue_button = Gtk.Button.new_with_label(t("Копировать выбранные файлы…", "Copy selected files…"))
        self.queue_button.set_sensitive(False)
        self.queue_button.get_accessible().set_name(t("Локальная очередь: копировать выбранные файлы без замены", "Local queue: copy selected files without replacement"))
        self.queue_button.connect("clicked", self.choose_queue_destination)
        controls.pack_start(self.queue_button, False, False, 0)
        page.pack_start(controls, False, False, 0)
        self.connect("delete-event", self._defer_close)
        self.connect("destroy", self._closed)

    def _schedule_split_clamp(self,*_):
        if not self.split_clamp_pending:
            self.split_clamp_pending=True;GLib.idle_add(self._clamp_split)

    def _clamp_split(self):
        self.split_clamp_pending=False
        if self.layout_mode!="wide" or self.pane.closed or self.destination_pane.closed:return GLib.SOURCE_REMOVE
        width=self.split.get_allocated_width()
        left=self.pane.get_preferred_width()[0]
        # Reserve a few pixels for the divider and not the child's natural
        # width; GTK permits a shrunken child to extend beyond the viewport.
        right=width-self.destination_pane.get_preferred_width()[0]-8
        if right>=left:
            current=self.split.get_position()
            requested=width//2 if self.split_balance_pending else current
            self.split_balance_pending=False
            bounded=max(left,min(right,requested))
            if bounded!=current:self.split.set_position(bounded)
        return GLib.SOURCE_REMOVE

    def _layout_allocated(self,_widget,allocation):
        self.layout_width=allocation.width
        if not self.layout_pending:
            self.layout_pending=True;GLib.idle_add(self._update_layout)

    def _update_layout(self):
        self.layout_pending=False
        if self.pane.closed or self.destination_pane.closed:return GLib.SOURCE_REMOVE
        minima=self.pane.get_preferred_width()[0]+self.destination_pane.get_preferred_width()[0]+16
        target="wide" if self.layout_width>=max(760,minima) else "compact"
        if target==self.layout_mode:return GLib.SOURCE_REMOVE
        for pane in (self.pane,self.destination_pane):pane.get_parent().remove(pane)
        if target=="wide":
            self.split.pack1(self.pane,resize=True,shrink=True);self.split.pack2(self.destination_pane,resize=True,shrink=True)
            self.split.set_position(self.layout_width//2);self.split.show_all()
        else:
            self.tabs.add_titled(self.pane,"source",t("Источник","Source"))
            self.tabs.add_titled(self.destination_pane,"destination",t("Назначение","Destination"))
            self.tabs.show_all();self.tabs.set_visible_child_name("source")
        self.layout_mode=target;self.layout.set_visible_child_name(target)
        if target=="wide":
            self.split_balance_pending=True;self._schedule_split_clamp()
        return GLib.SOURCE_REMOVE

    def _defer_close(self, *_):
        return self.defer_close_for_local_copy()

    def defer_close_for_local_copy(self):
        """Keep the result dialog alive through cancellation and cleanup."""
        if any(pane.folder_creating for pane in (self.pane, self.destination_pane)):
            self.present()
            return True
        for dialog in (self.copy_dialog, self.queue_dialog):
            if dialog is not None and dialog.job is not None:
                dialog._cancel()
                dialog.present()
                return True
        return False

    def _closed(self, *_):
        if self.picker is not None:
            picker, self.picker = self.picker, None
            picker.destroy()

    def _copy_available(self):
        available = self.picker is None and self.copy_dialog is None and self.queue_dialog is None
        selected = self.pane.selected_regular_files()
        self.copy_button.set_sensitive(available and selected is not None and len(selected) == 1)
        self.queue_button.set_sensitive(available and selected is not None and len(selected) > 1)

    def _destination_folder_hint(self):
        pane=self.destination_pane
        current=pane.catalog.catalog
        if pane.closed or pane.pending or not pane.active or current is None:return None
        try:return current.raw_path.decode("utf-8","strict")
        except UnicodeDecodeError:return None

    def _hint_picker(self,picker):
        folder=self._destination_folder_hint()
        if folder is not None:
            try:picker.set_current_folder(folder)
            except (TypeError,ValueError):pass

    def choose_destination(self, *_):
        selection = self.pane.selected_regular()
        if selection is None or self.picker is not None or self.copy_dialog is not None or self.queue_dialog is not None:
            return
        picker = Gtk.FileChooserNative.new(t("Новое локальное имя (без замены)", "New local name (no replacement)"), self,
                                           Gtk.FileChooserAction.SAVE, t("Выбрать", "Choose"), t("Отмена", "Cancel"))
        self.picker = picker
        picker.set_local_only(True)
        picker.set_modal(True)
        picker.set_do_overwrite_confirmation(False)
        self._hint_picker(picker)
        # Set the original filename only if it is valid UTF-8; never silently
        # substitute a display-escaped name as a filesystem path.
        try:
            picker.set_current_name(os.path.basename(selection[0]).decode("utf-8", "strict"))
        except UnicodeDecodeError:
            pass
        picker.connect("response", self.destination_chosen, selection)
        self._copy_available()
        picker.show()

    def destination_chosen(self, picker, response, selection):
        if picker is not self.picker:
            return
        destination = picker.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        self.picker = None
        picker.destroy()
        if destination is not None and selection != self.pane.selected_regular():
            self.notice.set_text(t("Выбор изменился. Локальное копирование не начато.", "Selection changed. Local copy did not start."))
        elif destination is not None:
            self.notice.set_text(t("Только локальные операции. Сетевая передача недоступна.", "Local operations only. Network transfer unavailable."))
            dialog = LocalCopyDialog(self, selection, os.fsencode(destination))
            self.copy_dialog = dialog
            dialog.connect("destroy", self._copy_closed)
            dialog.show_all()
        self._copy_available()

    def _copy_closed(self, dialog):
        self.copy_dialog = None
        if not self.pane.closed:
            # Refresh only the already visible local parent, never browse
            # an unrelated destination or start another operation.
            if dialog.published:
                self.pane.refresh_saved_file(dialog.destination)
                self.destination_pane.refresh_saved_file(dialog.destination)
            self._copy_available()

    def choose_queue_destination(self, *_):
        selection = self.pane.selected_regular_files()
        if (selection is None or len(selection) < 2 or self.picker is not None
                or self.copy_dialog is not None or self.queue_dialog is not None):
            return
        picker = Gtk.FileChooserNative.new(t("Папка для локальных копий (без замены)", "Local copy folder (no replacement)"), self,
                                           Gtk.FileChooserAction.SELECT_FOLDER, t("Выбрать", "Choose"), t("Отмена", "Cancel"))
        self.picker = picker
        picker.set_local_only(True)
        picker.set_modal(True)
        self._hint_picker(picker)
        picker.connect("response", self.queue_destination_chosen, selection)
        self._copy_available()
        picker.show()

    def queue_destination_chosen(self, picker, response, selection):
        if picker is not self.picker:
            return
        folder = picker.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        self.picker = None
        picker.destroy()
        if folder is not None:
            if selection != self.pane.selected_regular_files():
                self.notice.set_text(t("Выбор изменился. Очередь не начата.", "Selection changed. Queue did not start."))
            else:
                try:
                    items = plan(selection, os.fsencode(folder))
                except CopyError:
                    self.notice.set_text(t("Недопустимый выбор или превышен лимит локальной очереди.", "Invalid selection or local queue limit exceeded."))
                else:
                    dialog = LocalCopyQueueDialog(self, items)
                    self.queue_dialog = dialog
                    dialog.connect("destroy", self._queue_closed)
                    dialog.show_all()
        self._copy_available()

    def _queue_closed(self, dialog):
        self.queue_dialog = None
        if not self.pane.closed:
            for row in dialog.rows:
                if row.state in (State.SAVED, State.WARNING):
                    self.pane.refresh_saved_file(row.destination)
                    self.destination_pane.refresh_saved_file(row.destination)
                    break  # all destinations use the one explicitly chosen directory
            self._copy_available()
