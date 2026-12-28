"""Inject an offline synthetic final observer snapshot; no copying or Worker."""
from dataclasses import replace
import threading
import gi
gi.require_version("Gtk", "3.0")
from local_copy_queue import Item, State
from local_copy_queue_dialog import LocalCopyQueueDialog
from local_ui_text import t

def require(value, message):
    if not value:
        raise RuntimeError(message)

items = tuple(Item(f"/synthetic/{i}".encode(), 100, 0,
                   f"/synthetic-target/{i}".encode()) for i in range(4))
dialog = LocalCopyQueueDialog(None, items)
try:
    dialog.started = True
    dialog.start.set_sensitive(False)
    rows = (replace(items[0], state=State.SAVED),
            replace(items[1], state=State.COPY, done=40),
            replace(items[2], state=State.VERIFY, done=90),
            items[3])
    job = {"lock": threading.Lock(), "rows": rows, "finished": False}
    dialog.job = job
    dialog._show(rows)
    require(dialog.model[1][2].startswith(t("Копирование", "Copying")), "active state hidden")
    dialog.telemetry.set_text("synthetic previous rate")
    job["finished"] = True
    dialog._tick(job)
    require(dialog.telemetry.get_text() == "", "stale speed")
    require(dialog.outcome.get_text().startswith(t("Неопределённый итог", "Uncertain outcome")), "false outcome")
    require(t("без подтверждения: 3", "unconfirmed: 3") in dialog.status.get_text(), "unconfirmed rows missing")
    for i in (1, 2, 3):
        require(dialog.model[i][2].startswith(t("Итог не подтверждён", "Outcome unconfirmed")), "stale active/queued label")
    require(dialog.bar.get_fraction() == .25 and dialog.rows == rows, "snapshot mutated or progress inflated")
    require(not dialog.cancel.get_sensitive() and dialog.close_button.get_sensitive(), "stopped controls")
    require(t("Повтор автоматически не выполняется", "No automatic retry") in dialog.status.get_text(), "retry warning")
    print("SYNTHETIC_UNRESOLVED_FINAL_STATE_OK")
finally:
    dialog.destroy()
