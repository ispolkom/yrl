"""Strictly local synthetic window test on a separate Xvfb display."""
import os
import unittest
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk
from desktop_layout_demo import LayoutDemo
from local_ui_text import t, english
from pathlib import Path
from yrl_desktop import Desktop
from session_state import Phase


class LayoutSmoke(unittest.TestCase):
    def rendered_canvas(self, window):
        # The previous state-only test could pass while a Python draw callback
        # failed to convert cairo.Context in an installed guest. Capture the
        # real local synthetic widget after drawing instead.
        loop = GLib.MainLoop()
        GLib.timeout_add(200, lambda: (loop.quit(), False)[1])
        loop.run()
        coords = window.canvas.translate_coordinates(window, 0, 0)
        self.assertIsNotNone(coords)
        x, y = coords
        w, h = window.canvas.get_allocated_width(), window.canvas.get_allocated_height()
        self.assertGreater(w, 0)
        self.assertGreater(h, 0)
        pixbuf = Gdk.pixbuf_get_from_window(window.get_window(), x, y, w, h)
        self.assertIsNotNone(pixbuf, "synthetic canvas was not rendered")
        return bytes(pixbuf.get_pixels())

    def assert_visible_aspect(self, window):
        self.assertEqual(window.canvas.get_visible_child_name(), "sample")
        self.assertTrue(window.sample.get_mapped())
        self.assertTrue(window.sample_label.get_mapped())
        w = window.sample.get_allocated_width()
        h = window.sample.get_allocated_height()
        iw, ih = window.resolution
        self.assertGreater(w, 0)
        self.assertGreater(h, 0)
        self.assertAlmostEqual(w, h * iw / ih, delta=3)
        self.assertLessEqual(w, window.canvas.get_allocated_width())
        self.assertLessEqual(h, window.canvas.get_allocated_height())

    def test_actual_synthetic_canvas_pixels_and_aspect(self):
        window = LayoutDemo(initial_visible=False)
        try:
            window.show_all()
            stopped = self.rendered_canvas(window)
            self.assertEqual(window.canvas.get_visible_child_name(), "stopped")
            self.assertFalse(window.sample.get_mapped())
            window.toggle.clicked()
            for index in range(3):
                window.aspect.set_active(index)
                shown = self.rendered_canvas(window)
                self.assert_visible_aspect(window)
                self.assertNotEqual(stopped, shown)
                self.assertIn(t("СИНТЕТИЧЕСКИЙ ОБРАЗЕЦ","SYNTHETIC"), window.sample_label.get_tooltip_text())
            window.toggle.clicked()
            self.rendered_canvas(window)
            self.assertEqual(window.canvas.get_visible_child_name(), "stopped")
            self.assertFalse(window.sample.get_mapped())
        finally:
            window.destroy()

    def test_application_opens_only_local_demo_stopped(self):
        detectors = []
        app = Desktop(worker_detector=lambda: detectors.append("detect") or None)
        self.assertTrue(app.register())
        app.activate()
        self.addCleanup(lambda: app.window.destroy() if app.window is not None else None)
        calls = detectors[:]
        self.assertIsNone(app.worker)
        self.assertEqual(app.session.phase, Phase.IDLE)
        app.layout_button.emit("clicked")
        demo = app.layout_demo
        self.assertIsNotNone(demo)
        self.assertIs(demo.get_transient_for(), app.window)
        self.assertFalse(demo.demo_visible)
        self.assertIn(t("Нет подключения","Not connected"), demo.badge.get_text())
        self.assertIn(t("Показать демонстрацию","Show illustration"), demo.toggle.get_label())
        app.layout_button.emit("clicked")
        self.assertIs(app.layout_demo, demo)
        demo.toggle.emit("clicked")
        self.assertTrue(demo.demo_visible)
        demo.aspect.set_active(2)
        self.assertEqual(demo.resolution, (720, 1280))
        demo.toggle.emit("clicked")
        self.assertFalse(demo.demo_visible)
        self.assertIsNone(app.worker)
        self.assertEqual(app.session.phase, Phase.IDLE)
        self.assertEqual(detectors, calls)
        demo.destroy()
        self.assertIsNone(app.layout_demo)
        self.assertIsNone(demo.provider)
        app.layout_button.emit("clicked")
        self.assertIsNotNone(app.layout_demo)
        self.assertFalse(app.layout_demo.demo_visible)
        app.window.destroy()
        self.assertIsNone(app.layout_demo)

    def test_native_widgets_and_state(self):
        window = LayoutDemo()
        try:
            window.show_all()
            while Gtk.events_pending():
                Gtk.main_iteration_do(False)
            self.assertTrue(window.get_realized())
            if 'contrast' in os.environ.get('GTK_THEME', '').lower():
                self.assertIsNone(window.provider)
            self.assertIn(t('Нет подключения','Not connected'),window.badge.get_text())
            self.assertTrue(window.demo_visible)
            window.aspect.set_active(2)
            self.assertEqual(window.resolution, (720, 1280))
            window.toggle.clicked()
            self.assertFalse(window.demo_visible)
            self.assertIn(t('Нет подключения','Not connected'),window.badge.get_text())
            window.toggle.clicked()
            self.assertTrue(window.demo_visible)
        finally:
            window.destroy()


    def test_localized_native_window_captures(self):
        window=LayoutDemo(initial_visible=False)
        try:
            window.show_all();window.resize(640,460);self.rendered_canvas(window)
            self.assertEqual(window.toggle.get_label(),t('Показать демонстрацию','Show illustration'))
            self.assertIn(t('недоступны','unavailable'),window.footer.get_text())
            output=os.environ.get('YRL_DESKTOP_LAYOUT_OUTPUT')
            def capture(name):
                self.rendered_canvas(window)
                surface=window.get_window();frame=surface.get_frame_extents();root=Gdk.get_default_root_window()
                x=max(0,frame.x);y=max(0,frame.y);w=min(root.get_width()-x,frame.width);h=min(root.get_height()-y,frame.height)
                self.assertGreater(w,0);self.assertGreater(h,0)
                image=Gdk.pixbuf_get_from_window(root,x,y,w,h);self.assertIsNotNone(image)
                if output:image.savev(str(Path(output)/(name+'.png')),'png',[],[])
            capture('stopped');window.toggle.clicked()
            self.assertEqual(window.toggle.get_label(),t('Остановить демонстрацию','Stop illustration'))
            self.assert_visible_aspect(window);capture('shown')
            window.aspect.set_active(2);self.rendered_canvas(window);self.assert_visible_aspect(window);capture('portrait')
        finally:window.destroy()

if __name__ == '__main__':
    if not os.environ.get('YRL_SYNTHETIC_XVFB'):
        raise SystemExit('Run only under the isolated Xvfb fixture')
    unittest.main()
