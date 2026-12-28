"""Native local queue viewport with actual application palette; artificial snapshot only."""
from dataclasses import replace
import threading
import os
from pathlib import Path
from tempfile import TemporaryDirectory
if os.environ.get("YRL_SYNTHETIC_XVFB") != "1":
    raise SystemExit("Run only under isolated synthetic Xvfb fixture")
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk,GLib
from local_copy_queue import Item, State
from local_copy_queue_dialog import LocalCopyQueueDialog
from local_ui_text import t
from yrl_desktop import Desktop
from local_preferences import PreferenceStore
from local_profile_metadata import ProfileStore

def require(value, message):
    if not value:
        raise RuntimeError(message)

def capture(dialog, file):
    if not os.environ.get("YRL_METADATA_OUTPUT"):
        dialog.show_all()
    while Gtk.events_pending():
        Gtk.main_iteration_do(False)
    loop=GLib.MainLoop();GLib.timeout_add(200,lambda:(loop.quit(),False)[1]);loop.run()
    surface=dialog.get_window();image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height())
    require(image is not None, "window capture")
    if os.environ.get("YRL_METADATA_OUTPUT"):
        image.savev(str(Path(os.environ["YRL_METADATA_OUTPUT"])/file),"png",[],[])
from gi.repository import Gtk
items = tuple(Item(f"/synthetic/{i}".encode(), 100, 0,
                   f"/synthetic-target/{i}".encode()) for i in range(4))
temp=TemporaryDirectory()
app=Desktop(worker_detector=lambda:None, preference_store=PreferenceStore(Path(temp.name)/"ui.json"), metadata_store=ProfileStore(Path(temp.name)/"labels.json"))
require(app.register(),"application registration")
app.activate()
require(app.worker is None,"Worker unexpectedly present")
dialog = LocalCopyQueueDialog(app.window, items)
try:
    dialog.show_all()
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
    capture(dialog,"active.png")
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
    capture(dialog,"final.png")
    viewport=dialog.view.get_visible_range()
    print("VISIBLE_RANGE",None if viewport is None else [x.to_string() for x in viewport])
    # Verify all four synthetic status rows are visible at default size / 150% font scale.
    require(viewport is not None and viewport[-1].get_indices()[0]>=3, "queue viewport clips the four synthetic status rows")
    last=dialog.view.get_cell_area(Gtk.TreePath.new_from_indices([3]),dialog.view.get_columns()[0])
    x,y=dialog.view.convert_bin_window_to_tree_coords(last.x,last.y)
    visible=dialog.view.get_visible_rect()
    require(y>=visible.y and y+last.height<=visible.y+visible.height,"fourth row not entirely visible")
    dialog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([3]))
    capture(dialog,"selected-terminal.png")
    print("SYNTHETIC_UNRESOLVED_FINAL_STATE_OK")
finally:
    dialog.destroy()
    app.window.destroy()
    temp.cleanup()
