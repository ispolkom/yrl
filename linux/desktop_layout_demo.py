#!/usr/bin/python3
"""Native local layout demonstration, completely separate from YRL sessions."""
from pathlib import Path
import os
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('GdkPixbuf', '2.0')
from gi.repository import GdkPixbuf, Gtk, Pango
from local_ui_text import t, presentation_css

LOGO = Path(__file__).resolve().parents[1] / 'docs/ux/yandi-node-logo.png'
if not LOGO.is_file():
    LOGO = Path(__file__).resolve().parent / 'yandi-node-logo.png'
CSS = b"""
window.yrl-layout-demo, .yrl-layout-demo .surface { background: #0D1117; color: #E6EDF3; }
.yrl-layout-demo headerbar { background: #161B22; color: #E6EDF3; }
.yrl-layout-demo label { color: #A6B0BD; }
.yrl-layout-demo .title { color: #E6EDF3; font-size: 19px; font-weight: bold; }
.yrl-layout-demo .notice { color: #00D4AA; font-weight: bold; }
.yrl-layout-demo button { background: #121922; color: #E6EDF3; border-color: #707E8F; box-shadow: none; }
.yrl-layout-demo .sample-area { background: #0B1118; }
.yrl-layout-demo .sample-surface { background: #182A38; }
.yrl-layout-demo .sample-bar { background: #243B4C; }
.yrl-layout-demo .sample-marker { color: #2FE0C1; }
.yrl-layout-demo .sample-surface label { color: #e3eaf0; }
.yrl-layout-demo .sample-surface .sample-marker { color: #2FE0C1; }
.yrl-layout-demo .sample-block-0 { background: #254357; }
.yrl-layout-demo .sample-block-1 { background: #2B485B; }
.yrl-layout-demo .sample-block-2 { background: #314E61; }

"""


class LayoutDemo(Gtk.Window):
    def __init__(self, *, parent=None, initial_visible=True):
        super().__init__(title=t('YANDI Remote Link · Локальный макет','YANDI Remote Link · Local illustration'))
        self.get_style_context().add_class('yrl-layout-demo')
        if parent is not None:
            self.set_transient_for(parent)
            self.set_destroy_with_parent(True)
        self.set_default_size(960, 640)
        self.set_icon_from_file(str(LOGO))
        self.demo_visible = initial_visible
        self.resolution = (1280, 720)
        header = Gtk.HeaderBar(title='YANDI Remote Link', subtitle='YRL · Linux Desktop',
                               show_close_button=True)
        logo = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(
            str(LOGO), 40, 40, True))
        header.pack_start(logo)
        self.set_titlebar(header)
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=20)
        page.get_style_context().add_class('surface')
        self.add(page)
        self.badge = Gtk.Label(label=t('Нет подключения · Только локальная иллюстрация','Not connected · Local illustration only'),wrap=True)
        self.badge.get_style_context().add_class('notice')
        self.badge.set_halign(Gtk.Align.START)
        page.pack_start(self.badge, False, False, 0)
        title = Gtk.Label(label=t('Рабочий стол','Desktop illustration'))
        title.get_style_context().add_class('title')
        title.set_halign(Gtk.Align.START)
        page.pack_start(title, False, False, 0)
        controls = Gtk.Box(spacing=10)
        page.pack_start(controls, False, False, 0)
        controls.pack_start(Gtk.Label(label=t('Пропорции образца:','Illustration aspect:')), False, False, 0)
        self.aspect = Gtk.ComboBoxText()
        for value in ('16:9', '4:3', '9:16'):
            self.aspect.append_text(value)
        self.aspect.set_active(0)
        self.aspect.connect('changed', self.change_aspect)
        controls.pack_start(self.aspect, False, False, 0)
        self.toggle = Gtk.Button(label=t('Остановить демонстрацию','Stop illustration') if self.demo_visible
                                 else t('Показать демонстрацию','Show illustration'))
        self.toggle.connect('clicked', self.toggle_demo)
        controls.pack_end(self.toggle, False, False, 0)
        # Use native GTK layout/widgets rather than a Python Cairo draw
        # callback. The UI package requires GTK/gi, not the optional
        # python3-gi-cairo foreign struct converter.
        self.canvas = Gtk.Stack()
        self.canvas.get_style_context().add_class('sample-area')
        self.canvas.set_size_request(200, 200)
        self.canvas.set_transition_type(Gtk.StackTransitionType.NONE)
        self.stopped = Gtk.Label(label=t('Демонстрация остановлена','Illustration stopped'), xalign=0, yalign=0, margin=16)
        self.canvas.add_named(self.stopped, "stopped")
        self.sample_frame = Gtk.AspectFrame(xalign=0.5, yalign=0.5, ratio=1280 / 720,
                                            obey_child=False, shadow_type=Gtk.ShadowType.NONE)
        self.sample = Gtk.Grid(row_homogeneous=True, column_homogeneous=True, row_spacing=6)
        self.sample.get_style_context().add_class('sample-surface')
        bar = Gtk.Box(spacing=8, margin_left=12, margin_right=12)
        bar.get_style_context().add_class('sample-bar')
        marker = Gtk.Label(label='●')
        marker.get_style_context().add_class('sample-marker')
        bar.pack_start(marker, False, False, 0)
        bar.pack_start(Gtk.Label(label='YRL',ellipsize=Pango.EllipsizeMode.END,width_chars=1), True, True, 0)
        self.sample.attach(bar, 0, 0, 1, 1)
        heading = Gtk.Label(label=t('Образец','Sample'), xalign=0, margin_left=12, margin_right=12,
                            ellipsize=Pango.EllipsizeMode.END, width_chars=1)
        self.sample.attach(heading, 0, 1, 1, 1)
        for index in range(3):
            block = Gtk.Frame(shadow_type=Gtk.ShadowType.IN, margin_left=12, margin_right=12)
            block.get_style_context().add_class(f'sample-block-{index}')
            block.add(Gtk.Label(label=str(index+1), ellipsize=Pango.EllipsizeMode.END, width_chars=1))
            self.sample.attach(block, 0, index+2, 1, 1)
        self.sample_label = Gtk.Label(xalign=0, margin_left=12, margin_right=12,
                                     ellipsize=Pango.EllipsizeMode.END, width_chars=1)
        self.sample.attach(self.sample_label, 0, 5, 1, 1)
        self.sample_frame.add(self.sample)
        self.canvas.add_named(self.sample_frame, "sample")
        self.canvas.show_all()
        self.update_sample()
        page.pack_start(self.canvas, True, True, 0)
        self.footer = Gtk.Label(label=t('Только встроенная иллюстрация. Экран, ввод и буфер обмена недоступны.','Embedded illustration only. Screen capture, remote input and clipboard unavailable.'))
        self.footer.set_line_wrap(True)
        self.footer.set_halign(Gtk.Align.START)
        page.pack_start(self.footer, False, False, 0)
        self.provider = None
        screen = self.get_screen()
        settings = Gtk.Settings.get_for_screen(screen)
        theme = (os.environ.get("GTK_THEME") or settings.get_property("gtk-theme-name")).lower()
        if "contrast" not in theme:
            self.provider = Gtk.CssProvider()
            self.provider.load_from_data(presentation_css(CSS))
            Gtk.StyleContext.add_provider_for_screen(screen, self.provider,
                                                    Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
            self.connect("destroy", self.remove_style, screen)

    def remove_style(self, _window, screen):
        if self.provider is not None:
            Gtk.StyleContext.remove_provider_for_screen(screen, self.provider)
            self.provider = None

    def toggle_demo(self, _button):
        self.demo_visible = not self.demo_visible
        self.toggle.set_label(t('Остановить демонстрацию','Stop illustration') if self.demo_visible
                              else t('Показать демонстрацию','Show illustration'))
        self.update_sample()

    def change_aspect(self, combo):
        index = combo.get_active()
        if 0 <= index < 3:
            self.resolution = ((1280, 720), (1024, 768), (720, 1280))[index]
            self.update_sample()

    def update_sample(self):
        iw, ih = self.resolution
        self.sample_frame.set_property("ratio", iw / ih)
        self.sample_label.set_text(f"{iw}×{ih}")
        self.sample_label.set_tooltip_text(t(f"СИНТЕТИЧЕСКИЙ ОБРАЗЕЦ · {iw} × {ih}",f"SYNTHETIC · {iw} × {ih}"))
        self.canvas.set_visible_child_name("sample" if self.demo_visible else "stopped")


if __name__ == '__main__':
    window = LayoutDemo()
    window.connect('destroy', Gtk.main_quit)
    window.show_all()
    Gtk.main()
