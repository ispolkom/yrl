"""Local GTK queue receipt boundary; synthetic files only, no Worker/network."""
import hashlib
import os
from pathlib import Path
import sys
import time
from unittest.mock import patch
import gi
gi.require_version('Gtk','3.0')
gi.require_version('Gdk','3.0')
from gi.repository import Gdk, GLib
from local_copy import LocalCopyResult, copy_new_local
from local_copy_queue import State, plan, run
from local_copy_queue_dialog import LocalCopyQueueDialog
from local_ui_text import t


def require(value, message):
    if not value:
        raise RuntimeError(message)


def main(output):
    root=Path(output); src=root/'source'; dst=root/'destination'
    src.mkdir(); dst.mkdir()
    payloads=(b'confirmed',b'uncertain',b'skipped')
    paths=[src/f'{i}-Файл.txt' for i in range(3)]
    for path,data in zip(paths,payloads): path.write_bytes(data)
    selections=[(os.fsencode(p),p.stat().st_size,int(p.stat().st_mtime)) for p in paths]
    items=plan(selections,os.fsencode(dst)); dialog=LocalCopyQueueDialog(None,items)
    calls=[]
    def mocked_copy(*args):
        calls.append(args[0])
        if len(calls)==2:
            # Artificial invalid receipt: never write the second file.
            return LocalCopyResult(items[1].size-1,hashlib.sha256(payloads[1]).hexdigest(),False)
        return copy_new_local(*args)
    def controlled(items,cancel,notify): return run(items,cancel,notify,copy=mocked_copy)
    try:
        dialog.show_all()
        with patch('local_copy_queue_dialog.run',controlled):
            dialog.start.emit('clicked')
            deadline=time.monotonic()+8; context=GLib.MainContext.default()
            while dialog.job is not None and time.monotonic()<deadline:
                while context.pending(): context.iteration(False)
                time.sleep(.005)
            require(dialog.job is None,'local queue did not terminate')
        require([row.state for row in dialog.rows]==[State.SAVED,State.UNCERTAIN,State.SKIPPED],'unexpected local states')
        require(len(calls)==2 and not dialog.start.get_sensitive(),'automatic repeat or next item')
        require(dialog.bar.get_fraction()==1/3,'inflated success')
        require(dialog.rows[1].sha256=='' and dialog.model[1][3]=='','unconfirmed digest shown')
        require(dialog.outcome.get_text().startswith(t('Неопределённый итог','Uncertain outcome')),'uncertain result missing')
        require(t('Повтор автоматически не выполняется','No automatic retry') in dialog.status.get_text(),'explicit retry notice missing')
        require(not dialog.cancel.get_sensitive() and dialog.close_button.get_sensitive(),'completion controls')
        require([path.read_bytes() for path in paths]==list(payloads),'source changed')
        require(len(list(dst.iterdir()))==1 and (dst/paths[0].name).read_bytes()==payloads[0],'destination changed unexpectedly')
        require(dialog.rows[0].sha256==hashlib.sha256(payloads[0]).hexdigest(),'confirmed digest mismatch')
        # A state assertion is not a rendered frame: yield a bounded redraw window.
        draw=GLib.MainLoop(); GLib.timeout_add(200,lambda:(draw.quit(),False)[1]); draw.run()
        surface=dialog.get_window(); image=Gdk.pixbuf_get_from_window(surface,0,0,surface.get_width(),surface.get_height())
        require(image is not None,'screenshot unavailable'); image.savev(str(root/'queue-receipt.png'),'png',[],[])
        print('LOCAL_QUEUE_RECEIPT_UI_OK 1 saved / 1 uncertain / 1 skipped; 2 calls; source intact; no retry')
    finally: dialog.destroy()

if __name__=='__main__':
    require(len(sys.argv)==2,'disposable test directory required');main(sys.argv[1])
