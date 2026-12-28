"""Actual English GTK local view, two synthetic local copies, no Worker."""
import hashlib
import os
import tempfile
import time
from pathlib import Path
import gi
gi.require_version('Gtk','3.0')
from gi.repository import GLib, Gtk
from local_ui_text import english
from local_copy_queue import plan, State
from local_copy_queue_dialog import LocalCopyQueueDialog
from yrl_desktop import Desktop

def until(condition):
    context=GLib.MainContext.default();deadline=time.monotonic()+5
    while not condition() and time.monotonic()<deadline:
        while context.pending(): context.iteration(False)
        time.sleep(.005)
    if not condition(): raise RuntimeError('fixture deadline')

def check(condition, name):
    if not condition: raise RuntimeError(name)

if __name__ == '__main__':
    check(english(), 'launch in English UI language')
    app=Desktop(worker_detector=lambda:None);check(app.register(),'register');app.activate();app.show_local_files();local=app.local_files_window
    try:
        check(app.local_files_button.get_label()=='On-device files · offline','entry text')
        check(local.notice.get_text()=='Local operations only. Network transfer unavailable.','offline text')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=[root/'Отчёт.txt',root/'😀.txt'];dst=root/'copies';dst.mkdir()
            for i,path in enumerate(src):path.write_bytes(bytes([i])*128)
            rows=plan([(os.fsencode(p),p.stat().st_size,int(p.stat().st_mtime)) for p in src],os.fsencode(dst))
            dialog=LocalCopyQueueDialog(local, rows);dialog.show_all()
            check(dialog.start.get_label()=='Copy selected files','confirmation text')
            check([column.get_title() for column in dialog.view.get_columns()]==['Source','Destination','State / bytes','SHA-256'],'translated columns')
            dialog.start.emit('clicked');until(lambda:dialog.job is None)
            check(all(row.state is State.SAVED for row in dialog.rows),'actual copies saved')
            check('Saved: 2' in dialog.status.get_text() and dialog.bar.get_text()=='Saved files 2 / 2' and dialog.bar.get_fraction()==1 and 'Successful' in dialog.outcome.get_text(),'English outcomes')
            for p,row in zip(src,dialog.rows):
                check((dst/p.name).read_bytes()==p.read_bytes() and row.sha256==hashlib.sha256(p.read_bytes()).hexdigest(),'raw file name and bytes')
            check(app.worker is None,'no worker');dialog.destroy()
        print('ENGLISH_LOCAL_GTK_PASS')
    finally:app.window.destroy()
