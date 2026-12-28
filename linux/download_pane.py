"""One explicit local save target, one transfer, no implicit overwrite or retry."""
import os
from time import monotonic_ns

from gi.repository import GLib, Gtk

from download_frames import DownloadResult, UploadResult
from local_ui_text import t
from remote_catalog import CatalogError, EntryKind
from transfer_rate import TransferRate

_MESSAGES = {
    DownloadResult.SAVED: t("Файл сохранён.", "File saved."),
    DownloadResult.SAVED_SYNC_UNCONFIRMED: t("Файл сохранён, но запись каталога на диск не подтверждена.", "File saved, but directory write durability not confirmed."),
    DownloadResult.DESTINATION_EXISTS: t("Файл с таким именем уже есть. Выберите другое имя.", "A file with this name exists. Choose a different name."),
    DownloadResult.CANCELLED: t("Скачивание отменено, новый файл не сохранён.", "Download cancelled; new file not saved."),
    DownloadResult.FAILED: t("Файл не сохранён. Проверьте права, свободное место и подключение.", "File not saved. Check permissions, free space and connection."),
    DownloadResult.LIMIT: t("Файл превышает лимит скачивания.", "File exceeds the download limit."),
}
UNKNOWN = t("Итог скачивания неизвестен. Проверьте выбранную папку перед повтором.", "Download outcome unknown. Inspect selected folder before retrying.")

_UPLOAD_MESSAGES = {
    UploadResult.SAVED: t("Файл сохранён на сервере.", "File saved on the server."),
    UploadResult.DESTINATION_EXISTS: t("Имя занято. Файл на сервере не заменён.", "Name already taken. The remote file was preserved."),
    UploadResult.UNCERTAIN: t("Итог отправки неизвестен. Проверьте каталог сервера перед повтором.", "Upload outcome unknown. Check the remote directory before retrying."),
    UploadResult.UNSUPPORTED: t("Сервер не подтвердил сохранение без замены.", "The server did not confirm create-only saving."),
}
UPLOAD_UNKNOWN = _UPLOAD_MESSAGES[UploadResult.UNCERTAIN]


class DownloadPane(Gtk.Box):
    def __init__(self, window, pane, saved, clock=monotonic_ns):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.window, self.pane, self.saved = window, pane, saved
        self.clock = clock
        self.rate = TransferRate()
        self.rate_timer = None
        self.bridge = None
        self.picker = None
        self.upload_button = None
        self.upload_notice = None
        self.sending = False
        self.upload_supported = False
        self.transport_up = True
        self.remote_saved = None
        self.active = self.cancel_pending = False
        self.download = Gtk.Button.new_with_label(t("Скачать…", "Download…"))
        self.cancel = Gtk.Button.new_with_label(t("Отменить", "Cancel"))
        self.status = Gtk.Label(xalign=0, wrap=True, selectable=True)
        self.progress = Gtk.ProgressBar()
        self.progress.set_show_text(True)
        self.progress.get_style_context().add_class("yrl-download-progress")
        row = Gtk.Box(spacing=8)
        row.pack_start(self.download, False, False, 0)
        row.pack_start(self.cancel, False, False, 0)
        row.pack_start(self.status, True, True, 0)
        self.pack_start(row, False, False, 0)
        self.pack_start(self.progress, False, False, 0)
        self.telemetry = Gtk.Label(xalign=0, wrap=True)
        self.telemetry.set_no_show_all(True)
        self.telemetry.get_accessible().set_name(t("Скорость и оставшееся время передачи", "Transfer speed and remaining time"))
        self.pack_start(self.telemetry, False, False, 0)
        self.connect("destroy", lambda *_: self.clear_telemetry())
        self.download.connect("clicked", self.choose)
        self.cancel.connect("clicked", lambda *_: self.request_cancel())
        self.pane.view.get_selection().connect("changed", lambda *_: self.refresh())
        self.reset(None)

    def reset(self, bridge):
        self.close_picker()
        self.bridge = bridge
        self.sending = False
        self.upload_supported = False
        self.transport_up = True
        self.active = self.cancel_pending = False
        self.destination = None
        self.clear_telemetry()
        self.progress.set_fraction(0)
        self.progress.set_text(t("Нет активных скачиваний", "No active downloads"))
        self.status.set_text("")
        self.refresh()

    def close_picker(self):
        if self.picker is not None:
            picker, self.picker = self.picker, None
            picker.destroy()

    def selection(self):
        model, iterator = self.pane.view.get_selection().get_selected()
        catalog = self.pane.catalog
        if catalog is None or iterator is None or self.pane.busy:
            return None
        item = catalog.entries[model[iterator][3]]
        if item.kind is not EntryKind.FILE:
            return None
        try:
            return catalog, item, catalog.child(item)
        except CatalogError:
            return None

    def refresh(self):
        self.download.set_sensitive(self.bridge is not None and not self.active and self.transport_up
                                    and self.picker is None and self.selection() is not None)
        if self.upload_button is not None:
            self.upload_button.set_sensitive(self.upload_supported and self.transport_up
                and self.bridge is not None and not self.active and self.picker is None
                and self.pane.catalog is not None and not self.pane.busy)
        self.cancel.set_sensitive(self.active and not self.cancel_pending)

    def set_upload_support(self, supported):
        self.upload_supported = supported
        if self.upload_notice is not None:
            text = (t("Отправка сохраняет файл под новым именем без замены.",
                      "Send saves a new remote file without replacement.") if supported
                    else t("Отправка недоступна: сохранение без замены на сервере не подтверждено.",
                           "Send unavailable: no-replacement saving on server is not confirmed."))
            self.upload_notice.set_text(text)
            self.upload_button.set_tooltip_text(text)
            self.upload_button.get_accessible().set_description(text)
        self.refresh()

    def choose_upload(self, *_):
        if self.upload_button is None or not self.upload_button.get_sensitive():
            return
        catalog = self.pane.catalog
        picker = Gtk.FileChooserNative.new(t("Файл для отправки", "Choose a file to send"), self.window,
            Gtk.FileChooserAction.OPEN, t("Далее", "Next"), t("Отмена", "Cancel"))
        self.picker = picker
        picker.set_local_only(True)
        picker.set_modal(True)
        picker.connect("response", self.upload_file_response, catalog)
        self.refresh()
        picker.show()

    def upload_file_response(self, picker, response, catalog):
        if picker is not self.picker:
            return
        path = picker.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        self.close_picker()
        if path is not None and self.pane.catalog is catalog and self.transport_up:
            dialog = Gtk.Dialog(title=t("Новое имя на сервере", "New name on the server"),
                                transient_for=self.window, modal=True)
            self.picker = dialog
            dialog.add_button(t("Отмена", "Cancel"), Gtk.ResponseType.CANCEL)
            dialog.add_button(t("Отправить", "Send"), Gtk.ResponseType.ACCEPT)
            dialog.set_default_response(Gtk.ResponseType.ACCEPT)
            name = Gtk.Entry(max_length=255, activates_default=True)
            name.get_accessible().set_name(t("Новое имя файла", "New file name"))
            dialog.get_content_area().pack_start(name, True, True, 8)
            dialog.connect("response", self.upload_name_response, catalog, path, name)
            dialog.show_all()
        self.refresh()

    def upload_name_response(self, dialog, response, catalog, path, name):
        if dialog is not self.picker:
            return
        value = name.get_text() if response == Gtk.ResponseType.ACCEPT else None
        self.close_picker()
        if value is not None:
            self.start_upload(catalog, path, value)
        self.refresh()

    def start_upload(self, catalog, path, name):
        encoded = name.encode("utf-8")
        if encoded in (b"", b".", b"..") or b"/" in encoded or b"\0" in encoded or len(encoded) > 255:
            self.status.set_text(t("Укажите одно новое имя файла.", "Enter one new file name."))
            return False
        if (self.active or not self.transport_up or not self.upload_supported
                or self.bridge is None or catalog is None or self.pane.catalog is not catalog
                or self.pane.busy):
            self.status.set_text(t("Каталог или подключение изменились.", "The directory or connection changed."))
            return False
        remote = catalog.raw_path.rstrip(b"/") + b"/" + encoded
        if not self.bridge.upload(remote, os.fsencode(path)):
            self.status.set_text(t("Не удалось начать отправку.", "Could not start sending."))
            return False
        self.clear_telemetry()
        self.sending = True
        self.active = True
        self.cancel_pending = False
        self.pane.set_busy(True)
        self.progress.set_fraction(0)
        self.progress.set_text(t("Проверка локального файла…", "Checking the local file…"))
        self.status.set_text("")
        self.refresh()
        return True

    def choose(self, *_):
        selected = self.selection()
        if self.bridge is None or self.active or selected is None or self.picker is not None:
            return
        catalog, item, remote = selected
        picker = Gtk.FileChooserNative.new(t("Сохранить файл как", "Save file as"), self.window,
                                           Gtk.FileChooserAction.SAVE, t("Скачать", "Download"), t("Отмена", "Cancel"))
        self.picker = picker
        picker.set_local_only(True)
        try:
            name = item.raw_name.decode("utf-8")
            # Do not place invisible controls or escaped bytes in an editable
            # suggestion. The user can choose an explicit name instead.
            if name == item.name:
                picker.set_current_name(name)
        except UnicodeDecodeError:
            pass
        picker.set_modal(True)
        picker.connect("response", self.picker_response, catalog, remote)
        self.refresh()
        picker.show()

    def picker_response(self, picker, response, catalog, remote):
        if picker is not self.picker:
            return
        path = picker.get_filename() if response == Gtk.ResponseType.ACCEPT else None
        self.close_picker()
        if path is not None:
            if self.bridge is None or self.pane.catalog is not catalog or self.pane.busy:
                self.status.set_text(t("Список файлов изменился. Выберите файл снова.", "File listing changed. Select the file again."))
            elif self.bridge.download(remote, encoded_path := os.fsencode(path)):
                self.clear_telemetry()
                self.destination = encoded_path
                self.active = True
                self.cancel_pending = False
                self.pane.set_busy(True)
                self.progress.set_fraction(0)
                self.progress.set_text(t("Запрос файла…", "Requesting file…"))
                self.status.set_text("")
            else:
                self.status.set_text(t("Не удалось начать скачивание. Проверьте выбранный путь.", "Could not start download. Check selected path."))
        self.refresh()

    def request_cancel(self):
        if self.active and not self.cancel_pending and self.bridge.cancel_download():
            self.cancel_pending = True
            self.clear_telemetry()
            self.status.set_text(t("Отменяю…", "Cancelling…"))
            self.refresh()

    def observe_progress(self, done, total):
        if self.active and not self.cancel_pending:
            self.progress.set_fraction(done / total if total else 0)
            if done == total:
                self.progress.set_text(t("Проверка и сохранение…", "Verifying and saving…"))
                self.clear_telemetry()
                return
            self.progress.set_text(t(f"{done * 100 // total}% · {done:,} из {total:,} Б", f"{done * 100 // total}% · {done:,} of {total:,} B"))
            self.rate.observe(self.clock(), done, total)
            if self.show_telemetry():
                if self.rate_timer is None:
                    self.rate_timer = GLib.timeout_add(250, self.update_telemetry)
            else:
                self.stop_rate_timer()

    def show_telemetry(self):
        estimate = self.rate.estimate(self.clock())
        if estimate is None:
            self.telemetry.hide()
            self.telemetry.set_text("")
            return False
        speed, eta = estimate
        if speed >= 1024**2:
            display_speed = t(f"{speed / 1024**2:.1f} МиБ/с", f"{speed / 1024**2:.1f} MiB/s")
        elif speed >= 1024:
            display_speed = t(f"{speed / 1024:.1f} КиБ/с", f"{speed / 1024:.1f} KiB/s")
        else:
            display_speed = t(f"{speed} Б/с", f"{speed} B/s")
        hours, remainder = divmod(eta, 3600)
        minutes, seconds = divmod(remainder, 60)
        if hours >= 100:
            when = t("больше 100 ч", "over 100 h")
        elif hours:
            when = t(f"около {hours} ч {minutes} мин", f"about {hours} h {minutes} min")
        elif minutes:
            when = t(f"около {minutes} мин {seconds} с", f"about {minutes} min {seconds} s")
        else:
            when = t(f"около {seconds} с", f"about {seconds} s")
        text = t(f"{display_speed} · Осталось передать: {when}", f"{display_speed} · Payload remaining: {when}")
        if self.telemetry.get_text() != text:
            self.telemetry.set_text(text)
        self.telemetry.show()
        return True

    def update_telemetry(self):
        if self.show_telemetry():
            return GLib.SOURCE_CONTINUE
        self.rate_timer = None
        return GLib.SOURCE_REMOVE

    def stop_rate_timer(self):
        if self.rate_timer is not None:
            GLib.source_remove(self.rate_timer)
            self.rate_timer = None

    def clear_telemetry(self):
        self.stop_rate_timer()
        self.rate.reset()
        self.telemetry.hide()
        self.telemetry.set_text("")

    def complete(self, result):
        self.clear_telemetry()
        destination, self.destination = self.destination, None
        self.active = self.cancel_pending = False
        self.pane.set_busy(False)
        if isinstance(result, UploadResult):
            self.sending = False
            published = result is UploadResult.SAVED
            self.progress.set_fraction(1 if published else 0)
            self.progress.set_text(t("Сохранено", "Saved") if published else t("Отправка завершена", "Upload ended"))
            text = _UPLOAD_MESSAGES[result]
            self.status.set_text(text)
            if published and self.remote_saved is not None:
                self.remote_saved()
            self.refresh()
            return text
        published = result in (DownloadResult.SAVED, DownloadResult.SAVED_SYNC_UNCONFIRMED)
        self.progress.set_fraction(1 if published else 0)
        self.progress.set_text(t("Сохранено", "Saved") if published else t("Загрузка окончена", "Download ended"))
        text = _MESSAGES[result]
        self.status.set_text(text)
        if published and destination is not None:
            self.saved(destination)
        self.refresh()
        return text
