"""Actual GTK application and local file pane, artificial files only. No Worker."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk
from local_integrity import local_digest
from local_ui_text import t
from yrl_desktop import Desktop


class Picker:
    def __init__(self, path): self.path=path
    def get_filename(self): return str(self.path)
    def destroy(self): pass


class CompactIntegrityLayout(unittest.TestCase):
    def until(self, condition):
        ctx=GLib.MainContext.default(); deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            while ctx.pending(): ctx.iteration(False)
            if condition(): return
            time.sleep(.005)
        self.assertTrue(condition(),"GTK transition timed out")

    def pump(self):
        ctx=GLib.MainContext.default()
        for _ in range(10):
            while ctx.pending():ctx.iteration(False)
            time.sleep(.01)

    def capture(self, window, name):
        self.pump()
        surface=window.get_window()
        w,h=surface.get_width(),surface.get_height()
        geometry=Gdk.Display.get_default().get_monitor_at_window(surface).get_geometry()
        self.assertGreater(w,0);self.assertGreater(h,0)
        self.assertLessEqual(w,geometry.width);self.assertLessEqual(h,geometry.height)
        if output:=os.environ.get('YRL_LAYOUT_SCREENSHOTS'):
            pix=Gdk.pixbuf_get_from_window(surface,0,0,w,h)
            self.assertIsNotNone(pix)
            pix.savev(str(Path(output)/(name+'.png')),'png',[],[])
        print(f"SURFACE {name} {w}x{h}")

    def bounds(self, widget, window):
        self.assertTrue(widget.get_mapped())
        coords=widget.translate_coordinates(window,0,0);self.assertIsNotNone(coords)
        x,y=coords;surface=window.get_window()
        self.assertGreaterEqual(x,0);self.assertGreaterEqual(y,0)
        self.assertLessEqual(x+widget.get_allocated_width(),surface.get_width())
        self.assertLessEqual(y+widget.get_allocated_height(),surface.get_height())

    def test_existing_main_and_compact_local_integrity(self):
        app=Desktop(worker_detector=lambda:None)
        self.assertTrue(app.register());app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        app.window.resize(1000,800)
        self.pump();self.capture(app.window,'main')
        app.local_files_button.emit('clicked');local=app.local_files_window
        local.resize(1020,760);self.pump()
        pane=local.pane.integrity;expander=local.pane.integrity_expander
        self.assertFalse(expander.get_expanded());self.assertFalse(pane.get_mapped())
        self.assertEqual(expander.get_label(),t('Дополнительно · SHA-256','Advanced · SHA-256'))
        self.assertTrue(expander.get_can_focus());self.assertIn('SHA-256',expander.get_accessible().get_name())
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);payload=b'local integrity fixture';(root/'Яна 😀.txt').write_bytes(payload)
            picker=Picker(root);local.pane.picker=picker;local.pane.picker_response(picker,Gtk.ResponseType.ACCEPT)
            self.until(lambda:local.pane.catalog.catalog is not None)
            local.pane.catalog.view.get_selection().select_path(Gtk.TreePath.new_from_indices([0]))
            self.assertTrue(local.copy_button.get_sensitive());self.assertIsNone(pane.job)
            self.capture(local,'files-compact');compact=local.pane.catalog.get_allocated_height()
            self.bounds(local.copy_button,local);self.bounds(local.queue_button,local);self.bounds(expander,local)
            self.assertFalse(pane.get_mapped())
            expander.set_expanded(True);self.until(pane.get_mapped)
            self.assertIsNone(pane.job);self.assertEqual(pane.output.get_text(),'')
            self.pump();expanded=local.pane.catalog.get_allocated_height();self.assertLess(expanded,compact)
            self.assertTrue(pane.start.get_mapped());self.assertTrue(pane.start.get_sensitive())
            self.capture(local,'files-expanded');self.bounds(pane.start,local);self.bounds(pane.cancel,local);self.bounds(pane.reference,local);self.bounds(local.copy_button,local)
            started, release=threading.Event(),threading.Event()
            self.addCleanup(release.set)
            def delayed(*args):
                started.set();release.wait(5);return 'a'*64
            pane.digest=delayed;pane.start.emit('clicked');self.until(started.is_set)
            expander.set_expanded(False);self.assertTrue(expander.get_expanded())
            self.assertTrue(pane.cancel.get_mapped());self.assertTrue(pane.cancel.get_sensitive())
            pane.cancel.emit('clicked');release.set();self.until(lambda:pane.job is None)
            self.assertEqual(pane.output.get_text(),'')
            expander.set_expanded(False);self.until(lambda:not pane.get_mapped())
            self.assertTrue(local.copy_button.get_sensitive())
            expander.set_expanded(True);self.until(pane.get_mapped)
            pane.digest=local_digest;pane.reference.set_text(hashlib.sha256(payload).hexdigest());pane.start.emit('clicked')
            self.until(lambda:pane.job is None)
            self.assertEqual(pane.output.get_text(),hashlib.sha256(payload).hexdigest())
            self.assertIn(t('совпадают','match'),pane.comparison.get_text())
            expander.set_expanded(False);self.until(lambda:not pane.get_mapped())
            self.assertEqual(pane.output.get_text(),hashlib.sha256(payload).hexdigest())
            self.assertEqual((root/'Яна 😀.txt').read_bytes(),payload)
            self.assertTrue(local.copy_button.get_sensitive());self.assertIsNone(app.worker)
            layout=local.notice.create_pango_layout('YANDI Remote Link'); print('FONT_PIXEL_HEIGHT',layout.get_pixel_size()[1]);print('CATALOG_HEIGHT',compact,expanded)
        local.destroy()


if __name__=='__main__':unittest.main()
