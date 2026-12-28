"""Local-only SHA-256 presentation; selection never starts a read."""
from local_ui_text import t
import threading

from gi.repository import GLib, Gtk

from local_integrity import DigestComparison, IntegrityCancelled, IntegrityError, compare_digest, local_digest


class LocalIntegrityPane(Gtk.Box):
    def __init__(self, digest=local_digest):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.get_style_context().add_class("yrl-catalog-pane")
        self.digest = digest
        self.selection = None
        self.job = None
        self.closed = False
        row = Gtk.Box(spacing=8)
        self.pack_start(row, False, False, 0)
        self.start = Gtk.Button.new_with_label(t("SHA-256 локального файла", "Local file SHA-256"))
        self.start.connect("clicked", self._start)
        row.pack_start(self.start, False, False, 0)
        self.cancel = Gtk.Button.new_with_label(t("Отменить", "Cancel"))
        self.cancel.connect("clicked", self._cancel)
        row.pack_start(self.cancel, False, False, 0)
        self.status = Gtk.Label(xalign=0, wrap=True)
        row.pack_start(self.status, True, True, 0)
        self.bar = Gtk.ProgressBar()
        self.bar.get_style_context().add_class("yrl-local-integrity-progress")
        self.bar.get_accessible().set_name(t("Чтение локального файла", "Read local file"))
        self.pack_start(self.bar, False, False, 0)
        self.output = Gtk.Entry(editable=False, placeholder_text=t("Локальный SHA-256", "Local SHA-256"))
        self.output.get_accessible().set_name(t("Локальная контрольная сумма SHA-256", "Local SHA-256 digest"))
        self.reference = Gtk.Entry(placeholder_text=t("64 шестнадцатеричных символа", "64 hexadecimal characters"))
        self.reference.get_accessible().set_name(t("Введённый пользователем эталон SHA-256", "User-provided SHA-256 reference"))
        fields = Gtk.Grid(column_spacing=8, row_spacing=4)
        for index, (text, entry) in enumerate(((t("Получено", "Computed"), self.output), (t("Эталон", "Reference"), self.reference))):
            label = Gtk.Label(label=text, xalign=0)
            label.set_mnemonic_widget(entry)
            entry.set_hexpand(True)
            fields.attach(label, 0, index, 1, 1)
            fields.attach(entry, 1, index, 1, 1)
        self.pack_start(fields, False, False, 0)
        self.comparison = Gtk.Label(xalign=0, wrap=True)
        self.comparison.get_accessible().set_name(t("Результат сравнения SHA-256", "SHA-256 comparison result"))
        self.pack_start(self.comparison, False, False, 0)
        self.output.connect("changed", self._compare)
        self.reference.connect("changed", self._compare)
        self.connect("destroy", self._destroyed)
        self.select(None)

    def _destroyed(self, *_):
        self.closed = True
        if self.job is not None:
            self.job["cancel"].set()
            self.job = None
        self.selection = None

    def select(self, selection):
        if self.closed:
            return
        if self.job is not None:
            self.job["stale"] = True
            self.job["cancel"].set()
        self.selection = selection
        self.output.set_text("")
        self.reference.set_text("")
        self.reference.set_sensitive(selection is not None)
        self._compare()
        self._selection_status()
        self.bar.set_fraction(0)
        self._buttons()

    def _compare(self, *_):
        if self.closed:
            return
        result = compare_digest(self.output.get_text(), self.reference.get_text())
        text = {
            DigestComparison.NO_REFERENCE: t("Эталон не введён; совпадение не проверялось.", "Reference not entered; match not checked."),
            DigestComparison.INVALID_REFERENCE: t("Эталон должен содержать ровно 64 символа 0–9, A–F.", "Reference must contain exactly 64 characters 0–9, A–F."),
            DigestComparison.WAITING: t("Ожидается результат локального SHA-256.", "Waiting for local SHA-256."),
            DigestComparison.MATCH: t("Контрольные суммы совпадают.", "Digests match."),
            DigestComparison.MISMATCH: t("Контрольные суммы НЕ совпадают.", "Digests do NOT match."),
        }[result]
        self.comparison.set_text(text)

    def _selection_status(self):
        if self.job is not None:
            text = t("Завершение отмены предыдущего чтения…", "Finishing cancellation of previous read…")
        elif self.selection is None:
            text = t("Выберите один обычный локальный файл (до 512 МиБ).", "Select one regular local file (up to 512 MiB).")
        else:
            text = t("Нажмите SHA-256 для чтения выбранного файла.", "Press SHA-256 to read selected file.")
        self.status.set_text(text)

    def _buttons(self):
        self.start.set_sensitive(self.job is None and self.selection is not None)
        self.cancel.set_sensitive(self.job is not None and not self.job["cancel"].is_set())

    def _start(self, *_):
        if self.closed or self.job is not None or self.selection is None:
            return
        path, size, modified = self.selection
        job = {"cancel": threading.Event(), "progress": (0, size), "stale": False}
        self.job = job
        self.output.set_text("")
        self.bar.set_fraction(0)
        self.status.set_text(t("Чтение локального файла…", "Reading local file…"))
        self._buttons()

        def run():
            try:
                result = self.digest(path, size, modified, job["cancel"],
                                     lambda done, total: job.update(progress=(done, total)))
            except IntegrityCancelled:
                result = None
            except IntegrityError:
                result = False
            except Exception:
                # Do not expose paths, provider exceptions or file bytes.
                result = False
            GLib.idle_add(self._finished, job, result)

        try:
            threading.Thread(target=run, name="yrl-local-sha256", daemon=True).start()
        except RuntimeError:
            self._finished(job, False)
            return
        GLib.timeout_add(100, self._tick, job)

    def _tick(self, job):
        if self.closed or self.job is not job:
            return GLib.SOURCE_REMOVE
        if not job["stale"] and not job["cancel"].is_set():
            done, total = job["progress"]
            self.bar.set_fraction(min(1.0, done / total) if total else 0)
            self.status.set_text(t(f"Чтение локального файла: {done:,} из {total:,} Б", f"Reading local file: {done:,} of {total:,} B"))
        return GLib.SOURCE_CONTINUE

    def _cancel(self, *_):
        if self.job is not None:
            self.job["cancel"].set()
            self.output.set_text("")
            self.status.set_text(t("Отменяю чтение…", "Cancelling read…"))
            self._buttons()

    def _finished(self, job, result):
        if self.closed or self.job is not job:
            return GLib.SOURCE_REMOVE
        self.job = None
        if not job["stale"]:
            if job["cancel"].is_set() or result is None:
                self.status.set_text(t("Отменено. Результат не сохранён.", "Cancelled. Result not retained."))
                self.bar.set_fraction(0)
            elif result is False:
                self.status.set_text(t("Файл недоступен или изменился. Обновите список.", "File unavailable or changed. Refresh listing."))
                self.bar.set_fraction(0)
            else:
                self.output.set_text(result)
                self.output.set_position(0)
                self.bar.set_fraction(1)
                self.status.set_text(t("SHA-256 прочитанных байтов. Не подтверждение передачи.", "SHA-256 of bytes read. Not a transfer receipt."))
        else:
            self._selection_status()
        self._buttons()
        return GLib.SOURCE_REMOVE
