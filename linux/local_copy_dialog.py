"""Explicit offline local copy dialog. Not used by a connected workspace."""
from local_ui_text import t
import os
import threading
import time

from gi.repository import GLib, Gtk, Pango

from local_copy import CopyCancelled, CopyCleanupError, CopyError, CopyExists, CopyNoSpace, copy_new_local
from remote_catalog import display_bytes
from transfer_rate import TransferRate


class LocalCopyDialog(Gtk.Dialog):
    def __init__(self, parent, selection, destination, copy=copy_new_local, *, clock=time.monotonic_ns):
        super().__init__(title=t("Копирование локального файла", "Local file copy"), transient_for=parent, modal=True,
                         destroy_with_parent=True)
        self.set_default_size(580, 280)
        self.get_style_context().add_class("yrl-main-surface")
        self.get_content_area().get_style_context().add_class("yrl-catalog-pane")
        self.selection = selection
        self.destination = destination
        self.copy = copy
        self.job = None
        self.closed = False
        self.published = False
        self.clock = clock
        self.phase_rate = TransferRate()
        self.rate_phase = None
        path, size, _ = selection
        body = self.get_content_area()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        body.add(box)
        self.source_name, self.source_field = self._path_field(box, t("Источник", "Source"), path)
        self.destination_name, self.destination_field = self._path_field(box, t("Новое локальное имя", "New local name"), destination)
        box.pack_start(Gtk.Label(label=t(f"{size:,} Б · существующий файл не заменяется.", f"{size:,} B · existing file is not replaced."), xalign=0, wrap=True),
                       False, False, 0)
        self.status = Gtk.Label(label=t("Нажмите «Копировать» для явного запуска.", "Press Copy to confirm."), xalign=0, wrap=True)
        box.pack_start(self.status, False, False, 0)
        self.bar = Gtk.ProgressBar()
        self.bar.get_style_context().add_class("yrl-local-integrity-progress")
        self.bar.get_accessible().set_name(t("Локальное копирование и контроль", "Local copy and verification"))
        box.pack_start(self.bar, False, False, 0)
        self.telemetry = Gtk.Label(xalign=0, wrap=True, no_show_all=True)
        self.telemetry.get_accessible().set_name(t("Оценка скорости и времени текущего этапа", "Estimated speed and time for current phase"))
        box.pack_start(self.telemetry, False, False, 0)
        self.result = Gtk.Entry(editable=False, placeholder_text=t("SHA-256 проверенной локальной копии", "SHA-256 of verified local copy"))
        self.result.get_accessible().set_name(t("SHA-256 проверенной локальной копии", "SHA-256 of verified local copy"))
        box.pack_start(self.result, False, False, 0)
        buttons = Gtk.Box(spacing=8)
        box.pack_start(buttons, False, False, 0)
        self.start = Gtk.Button.new_with_label(t("Копировать", "Copy"))
        self.start.connect("clicked", self._start)
        buttons.pack_start(self.start, False, False, 0)
        self.cancel = Gtk.Button.new_with_label(t("Отменить", "Cancel"))
        self.cancel.set_sensitive(False)
        self.cancel.connect("clicked", self._cancel)
        buttons.pack_start(self.cancel, False, False, 0)
        self.close_button = Gtk.Button.new_with_label(t("Закрыть", "Close"))
        self.close_button.connect("clicked", self._close)
        buttons.pack_end(self.close_button, False, False, 0)
        self.connect("delete-event", self._delete)
        self.connect("destroy", self._destroyed)

    @staticmethod
    def _path_field(box, label, raw):
        # Show the selected basename separately: the common parent prefix
        # must not hide the distinction between source and destination.
        full = display_bytes(raw)
        name = Gtk.Label(label=label + ": " + display_bytes(os.path.basename(raw)), xalign=0)
        name.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        name.set_tooltip_text(full)
        box.pack_start(name, False, False, 0)
        field = Gtk.Entry(editable=False, text=full)
        # Plain text, never markup or a path reconstructed from a label.
        field.set_tooltip_text(full)
        field.get_accessible().set_name(label)
        field.get_accessible().set_description(full)
        box.pack_start(field, False, False, 0)
        return name, field

    def _start(self, *_):
        if self.closed or self.job is not None or not self.start.get_sensitive():
            return
        path, size, modified = self.selection
        job = {"cancel": threading.Event(), "progress": ("copy", 0, size)}
        self.job = job
        self.rate_phase = None
        self._clear_telemetry()
        self.start.set_sensitive(False)  # No automatic retry, including ambiguous results.
        self.cancel.set_sensitive(True)
        self.close_button.set_sensitive(False)
        self.status.set_text(t("Локальное копирование…", "Local copying…"))

        def run():
            try:
                result = self.copy(path, size, modified, self.destination, job["cancel"],
                                   lambda phase, done, total: job.update(progress=(phase, done, total)))
            except CopyCancelled:
                result = "cancelled"
            except CopyExists:
                result = "exists"
            except CopyCleanupError:
                result = "cleanup"
            except CopyNoSpace:
                result = "no_space"
            except CopyError:
                result = "failed"
            except Exception:
                result = "unknown"
            GLib.idle_add(self._finished, job, result)

        try:
            threading.Thread(target=run, daemon=False, name="yrl-local-copy").start()
        except RuntimeError:
            self._finished(job, "failed")
            return
        GLib.timeout_add(100, self._tick, job)

    def _clear_telemetry(self):
        self.phase_rate.reset()
        self.telemetry.set_text("")
        self.telemetry.hide()

    def _tick(self, job):
        if self.closed or self.job is not job:
            return GLib.SOURCE_REMOVE
        if not job["cancel"].is_set():
            phase, done, total = job["progress"]
            if self.rate_phase != phase:
                self._clear_telemetry()
                self.rate_phase = phase
            # The last readback sample precedes final validation, no-replace
            # publication and cleanup. Only _finished may show completion.
            fraction = done / total if total else 1
            self.bar.set_fraction(min(0.99, max(0., (fraction + (1 if phase == "verify" else 0))/2)))
            if done == total:
                self._clear_telemetry()
                self.status.set_text(t("Завершение проверки и сохранение…", "Completing verification and saving…") if phase == "verify"
                                     else t("Подготовка проверки локальной копии…", "Preparing local copy verification…"))
                return GLib.SOURCE_CONTINUE
            self.status.set_text((t("Проверка локальной копии", "Verifying local copy") if phase == "verify" else t("Локальное копирование", "Local copying"))
                                 + t(f": {done:,} из {total:,} Б", f": {done:,} of {total:,} B"))
            estimate = self.phase_rate.observe(self.clock(), done, total)
            if estimate is None:
                self.telemetry.set_text("")
                self.telemetry.hide()
            else:
                speed, eta = estimate
                units = (t(f"{speed / 1024**2:.1f} МиБ/с", f"{speed / 1024**2:.1f} MiB/s") if speed >= 1024**2 else
                         t(f"{speed / 1024:.1f} КиБ/с", f"{speed / 1024:.1f} KiB/s") if speed >= 1024 else t(f"{speed} Б/с", f"{speed} B/s"))
                hours, remainder = divmod(eta, 3600)
                minutes, seconds = divmod(remainder, 60)
                when = (t("более 100 ч", "over 100 h") if hours >= 100 else t(f"около {hours} ч {minutes} мин", f"about {hours} h {minutes} min") if hours else
                        t(f"около {minutes} мин {seconds} с", f"about {minutes} min {seconds} s") if minutes else t(f"около {seconds} с", f"about {seconds} s"))
                self.telemetry.set_text(t(f"{units} · До конца этапа: {when}", f"{units} · Current phase: {when} remaining"))
                self.telemetry.show()
        return GLib.SOURCE_CONTINUE

    def _cancel(self, *_):
        if self.job is not None:
            self.job["cancel"].set()
            self._clear_telemetry()
            self.cancel.set_sensitive(False)
            self.status.set_text(t("Отмена запрошена; ожидайте окончательного результата.", "Cancellation requested; wait for final outcome."))

    def _close(self, *_):
        if self.job is None:
            self.destroy()
        else:
            self._cancel()

    def _delete(self, *_):
        if self.job is not None:
            self._cancel()
            return True
        return False

    def _destroyed(self, *_):
        self.closed = True
        if self.job is not None:
            self.job["cancel"].set()
            self.job = None

    def _finished(self, job, result):
        if self.closed or self.job is not job:
            return GLib.SOURCE_REMOVE
        self.job = None
        self._clear_telemetry()
        self.cancel.set_sensitive(False)
        self.close_button.set_sensitive(True)
        if isinstance(result, str):
            self.bar.set_fraction(0)
            self.status.set_text({
                "cancelled": t("Отменено до сохранения. Новая копия не создана.", "Cancelled before publication. No new copy."),
                "exists": t("Такое имя уже существует. Замены не было.", "Name already exists. Not replaced."),
                "cleanup": t("Файл не опубликован; временная папка могла остаться в месте назначения.", "File not published; temporary folder may remain in destination."),
                "no_space": t("Недостаточно свободного места. Копия не сохранена.", "Insufficient free space. Copy not saved."),
                "failed": t("Копия не создана. Проверьте выбор, доступ и файловую систему.", "Copy not created. Check selection, permissions and filesystem."),
                "unknown": t("Неопределённый результат. Проверьте место назначения перед новым действием.", "Uncertain outcome. Inspect destination before another action."),
            }[result])
        else:
            self.published = True
            self.result.set_text(result.sha256)
            self.result.set_position(0)
            self.bar.set_fraction(1)
            self.status.set_text(t("Копия создана без замены; проверьте место назначения и надёжность записи.", "Copy created without replacement; inspect destination and write durability.")
                                 if result.warning else t("Локальная копия проверена и сохранена без замены.", "Local copy verified and saved without replacement."))
        return GLib.SOURCE_REMOVE
