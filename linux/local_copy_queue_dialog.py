"""Explicit queue in the existing offline local files window."""
from local_ui_text import t
import threading
import time

from gi.repository import GLib, Gtk, Pango

from local_copy_queue import State, TERMINAL, run, summarize
from transfer_rate import TransferRate
from remote_catalog import display_bytes


_LABELS = {State.QUEUED: t("В очереди", "Queued"), State.COPY: t("Копирование", "Copying"),
           State.VERIFY: t("Проверка", "Verifying"), State.SAVED: t("Сохранено", "Saved"),
           State.WARNING: t("Сохранено с предупреждением", "Saved with warning"), State.EXISTS: t("Имя занято — не заменено", "Name exists — not replaced"),
           State.CANCELLED: t("Отменено", "Cancelled"), State.FAILED: t("Ошибка локального копирования", "Local copy failed"),
           State.NO_SPACE: t("Недостаточно свободного места — файл не сохранён", "Insufficient free space — file not saved"),
           State.UNCERTAIN: t("Неопределённый итог — проверьте назначение", "Uncertain outcome — inspect destination"),
           State.SKIPPED: t("Не начато", "Not started")}


_OUTCOMES = {"waiting": ("Ожидание подтверждения", "Waiting for confirmation"),
    "running": ("Локальная очередь выполняется", "Local queue running"),
    "success": ("Все файлы успешно сохранены", "Successfully saved all files"),
    "partial_warning": ("Сохранение с предупреждением — проверьте назначение", "Saved with warning — inspect destination"),
    "partial_cancelled": ("Частично сохранено · есть отменённые файлы", "Partially saved · files cancelled"),
    "cancelled": ("Есть отменённые файлы · нет подтверждённых копий", "Files cancelled · no confirmed copies"),
    "partial_error": ("Частично сохранено · есть ошибки", "Partially saved · errors"),
    "error": ("Ошибка · нет подтверждённых копий", "Error · no confirmed copies"),
    "partial_conflict": ("Частично сохранено · конфликт имён", "Partially saved · name conflict"),
    "conflict": ("Конфликт имён · нет подтверждённых копий", "Name conflict · no confirmed copies"),
    "uncertain": ("Неопределённый итог — проверьте назначение", "Uncertain outcome — inspect destination")}


class LocalCopyQueueDialog(Gtk.Dialog):
    def __init__(self, parent, items):
        super().__init__(title=t("Очередь локальных копий", "Local copy queue"), transient_for=parent,
                         modal=True, destroy_with_parent=True)
        self.set_default_size(900, 520)
        self.get_style_context().add_class("yrl-main-surface")
        self.items = items
        self.rows = items
        self.job = None
        self.closed = False
        self.started = False
        self.cancel_event = threading.Event()
        self.item_cancellations = tuple(threading.Event() for _ in items)
        self.phase_rate = TransferRate()
        self.rate_phase = None
        self.clock = time.monotonic_ns
        body = self.get_content_area()
        body.get_style_context().add_class("yrl-catalog-pane")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        body.pack_start(box, True, True, 0)
        box.pack_start(Gtk.Label(label=t("Только выбранные локальные файлы. Существующие имена не заменяются. Запуск — после подтверждения.", "Selected local files only. Existing names are not replaced. Starts after confirmation."),
                                 xalign=0, wrap=True), False, False, 0)
        self.model = Gtk.ListStore(str, str, str, str)
        self.view = Gtk.TreeView(model=self.model, enable_search=False)
        self.view.get_accessible().set_name(t("Очередь локальных копий: исходный путь, назначение, состояние и SHA-256", "Local copy queue: source path, destination, status and SHA-256"))
        for index, (title, width) in enumerate(((t("Источник", "Source"), 195), (t("Назначение", "Destination"), 195),
                                                (t("Состояние / байты", "State / bytes"), 255), ("SHA-256", 180))):
            cell = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.MIDDLE if index < 2 else Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, cell, text=index)
            column.set_resizable(True)
            column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            column.set_fixed_width(width)
            column.set_min_width(90)
            self.view.append_column(column)
        self.scroll = Gtk.ScrolledWindow()
        self.scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        # Keep a usable row viewport when localized summaries wrap at large font sizes.
        self.scroll.set_min_content_height(180)
        self.scroll.add(self.view)
        box.pack_start(self.scroll, True, True, 0)
        # Full paths, outcome and digest remain selectable even when table
        # cells are ellipsized. Never reconstruct a filesystem name from UI.
        details = Gtk.Grid(column_spacing=8, row_spacing=4)
        self.detail_fields = []
        for index, title in enumerate((t("Источник", "Source"), t("Назначение", "Destination"), t("Состояние", "State"), "SHA-256")):
            label = Gtk.Label(label=title, xalign=0)
            entry = Gtk.Entry(editable=False, hexpand=True, width_chars=1)
            entry.get_accessible().set_name(t("Полное значение: ", "Full value: ") + title)
            details.attach(label, 0, index, 1, 1)
            details.attach(entry, 1, index, 1, 1)
            self.detail_fields.append(entry)
        box.pack_start(details, False, False, 0)
        self.view.get_selection().connect("changed", self._show_details)
        self.bar = Gtk.ProgressBar(show_text=True)
        self.bar.get_style_context().add_class("yrl-local-integrity-progress")
        self.bar.get_accessible().set_name(t("Доля подтверждённых сохранённых файлов", "Confirmed saved file proportion"))
        box.pack_start(self.bar, False, False, 0)
        self.outcome = Gtk.Label(xalign=0, wrap=True)
        self.outcome.get_style_context().add_class('title')
        box.pack_start(self.outcome, False, False, 0)
        self.status = Gtk.Label(xalign=0, wrap=True)
        box.pack_start(self.status, False, False, 0)
        self.telemetry = Gtk.Label(xalign=0, wrap=True)
        box.pack_start(self.telemetry, False, False, 0)
        buttons = Gtk.Box(spacing=8)
        box.pack_start(buttons, False, False, 0)
        self.start = Gtk.Button.new_with_label(t("Копировать выбранные файлы", "Copy selected files"))
        self.start.connect("clicked", self._start)
        buttons.pack_start(self.start, False, False, 0)
        self.cancel = Gtk.Button.new_with_label(t("Отменить очередь", "Cancel queue"))
        self.cancel.set_sensitive(False)
        self.cancel.connect("clicked", self._cancel)
        buttons.pack_start(self.cancel, False, False, 0)
        self.cancel_item = Gtk.Button.new_with_label(t("Отменить выбранный файл", "Cancel selected file"))
        self.cancel_item.connect("clicked", self._cancel_selected)
        buttons.pack_start(self.cancel_item, False, False, 0)
        self.close_button = Gtk.Button.new_with_label(t("Закрыть", "Close"))
        self.close_button.connect("clicked", self._close)
        buttons.pack_end(self.close_button, False, False, 0)
        self.connect("delete-event", self._delete)
        self.connect("destroy", self._destroyed)
        for row in items:
            self.model.append((display_bytes(row.source), display_bytes(row.destination), _LABELS[row.state], ""))
        self.view.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
        self._show(items)

    def _show_details(self, *_):
        index = self._selected_index()
        self.cancel_item.set_sensitive(index is not None and self.job is not None and
            self.rows[index].state not in TERMINAL and not self.cancel_event.is_set() and
            not self.item_cancellations[index].is_set())
        model, selected = self.view.get_selection().get_selected()
        for index, entry in enumerate(self.detail_fields):
            value = model.get_value(selected, index) if selected is not None else ""
            entry.set_text(value)
            entry.set_tooltip_text(value)
            entry.get_accessible().set_description(value)

    def _show(self, rows):
        self.rows = rows
        finished = self.started and self.job is None
        summary = summarize(rows, finished=finished)
        for index, row in enumerate(rows):
            value = _LABELS[row.state]
            if row.state in (State.COPY, State.VERIFY):
                value += t(f": {row.done:,} / {row.size:,} Б", f": {row.done:,} / {row.size:,} B")
            elif row.state in (State.SAVED, State.WARNING):
                value += t(f": {row.size:,} Б", f": {row.size:,} B")
            if finished and row.state not in TERMINAL:
                value = t("Итог не подтверждён · последнее состояние: ", "Outcome unconfirmed · last observed: ") + value
            self.model[index][2] = value
            self.model[index][3] = row.sha256
        self._show_details()
        self.bar.set_fraction(summary.saved_fraction)
        self.bar.set_text(t(f"Сохранено файлов {summary.saved} / {summary.total}", f"Saved files {summary.saved} / {summary.total}"))
        self.outcome.set_text(t(*_OUTCOMES[summary.status]))
        self.status.set_text(t(f"Сохранено: {summary.saved}; подтверждённые байты: {summary.saved_bytes:,} / {summary.total_bytes:,}; обработано: {summary.processed} / {summary.total}; не начато: {summary.skipped}; отменено: {summary.cancelled}; конфликты: {summary.conflicts}; ошибки: {summary.failed} (нехватка места: {summary.no_space}); предупреждения: {summary.warnings}; неопределённые: {summary.uncertain}.",
                               f"Saved: {summary.saved}; verified bytes: {summary.saved_bytes:,} / {summary.total_bytes:,}; processed: {summary.processed} / {summary.total}; not started: {summary.skipped}; cancelled: {summary.cancelled}; conflicts: {summary.conflicts}; errors: {summary.failed} (insufficient space: {summary.no_space}); warnings: {summary.warnings}; uncertain: {summary.uncertain}." ) +
                             (t(f" без подтверждения: {summary.unresolved}.", f" unconfirmed: {summary.unresolved}.") if finished else "") +
                             (t(" Отмена запрошена; ожидайте окончательного результата.", " Cancellation requested; wait for final outcome.") if self.cancel_event.is_set() and self.job is not None else ""))
        active = next(((i,row) for i,row in enumerate(rows) if row.state in (State.COPY, State.VERIFY)), None)
        if active is None or self.job is None or self.cancel_event.is_set():
            self.rate_phase = None
            self.phase_rate.reset()
            self.telemetry.set_text("")
        else:
            index, row = active
            phase = (index, row.state)
            if phase != self.rate_phase:
                self.phase_rate.reset()
                self.rate_phase = phase
            estimate = self.phase_rate.observe(self.clock(), row.done, row.size)
            if estimate is None:
                self.telemetry.set_text("")
            else:
                speed, eta = estimate
                units = t(f"{speed / 1024**2:.1f} МиБ/с", f"{speed / 1024**2:.1f} MiB/s") if speed >= 1024**2 else t(f"{speed / 1024:.1f} КиБ/с", f"{speed / 1024:.1f} KiB/s")
                phase_name = t("Копирование", "Copying") if row.state is State.COPY else t("Проверка", "Verifying")
                self.telemetry.set_text(phase_name + " · " + units + t(f" · до конца текущего этапа ≈ {eta} с", f" · current phase ≈ {eta} s remaining"))

    def _start(self, *_):
        if self.closed or self.started or not self.start.get_sensitive():
            return
        self.started = True
        job = {"lock": threading.Lock(), "rows": self.items, "finished": False}
        self.job = job
        self.start.set_sensitive(False)
        self.cancel.set_sensitive(True)
        self.close_button.set_sensitive(False)

        def notify(rows):
            with job["lock"]:
                job["rows"] = rows

        def worker():
            try:
                run(self.items, self.cancel_event, notify, item_cancellations=self.item_cancellations)
            finally:
                with job["lock"]:
                    job["finished"] = True

        try:
            threading.Thread(target=worker, daemon=False, name="yrl-local-copy-queue").start()
        except RuntimeError:
            self.job = None
            self.cancel.set_sensitive(False)
            self.close_button.set_sensitive(True)
            self.outcome.set_text(t("Ошибка запуска · нет копий", "Start error · no copies"))
            self.status.set_text(t("Не удалось запустить очередь; файлы не копировались.", "Could not start queue; no files copied."))
            return
        GLib.timeout_add(100, self._tick, job)

    def _tick(self, job):
        if self.closed or self.job is not job:
            return GLib.SOURCE_REMOVE
        with job["lock"]:
            rows, finished = job["rows"], job["finished"]
        if finished:
            self.job = None
            self.cancel.set_sensitive(False)
            self.close_button.set_sensitive(True)
        self._show(rows)
        if finished and any(row.state is State.UNCERTAIN or row.state not in TERMINAL for row in rows):
            self.status.set_text(self.status.get_text()+t(" Повтор автоматически не выполняется.", " No automatic retry."))
        return GLib.SOURCE_REMOVE if finished else GLib.SOURCE_CONTINUE

    def _cancel(self, *_):
        if self.job is not None:
            self.cancel_event.set()
            self.cancel.set_sensitive(False)
            self._show(self.rows)

    def _selected_index(self):
        model, iterator = self.view.get_selection().get_selected()
        return model.get_path(iterator).get_indices()[0] if iterator is not None else None

    def _cancel_selected(self, *_):
        index = self._selected_index()
        if index is not None and self.cancel_item.get_sensitive():
            self.item_cancellations[index].set()
            self._show_details()

    def _close(self, *_):
        if self.job is None:
            self.destroy()
        else:
            self._cancel()

    def _delete(self, *_):
        if self.job is None:
            return False
        self._cancel()
        return True

    def _destroyed(self, *_):
        self.closed = True
        self.cancel_event.set()
