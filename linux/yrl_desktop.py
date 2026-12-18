#!/usr/bin/python3
"""Native GTK 3 desktop preview. No connection/session controls yet."""
import sys
import threading
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

from build_info import BuildInfoError, inspect_managed_client

NAME = "YANDI Remote Link"
APP_ID = "org.yrl.desktop"
LOCAL_DATA = Path(__file__).resolve().parent
LOGO = LOCAL_DATA.parent / "docs" / "ux" / "yandi-node-logo.png"
if not LOGO.is_file():
    LOGO = LOCAL_DATA / "yandi-node-logo.png"


class Desktop(Gtk.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)
        self.window = None
        self.about_dialog = None

    def do_activate(self):
        if self.window:
            self.window.present()
            return
        window = Gtk.ApplicationWindow(application=self, title=f"{NAME} · YRL")
        self.window = window
        window.set_default_size(580, 400)
        window.set_icon_from_file(str(LOGO))
        window.connect("destroy", lambda *_: setattr(self, "window", None))
        header = Gtk.HeaderBar(title=NAME, subtitle="YRL · Linux Desktop Preview",
                               show_close_button=True)
        about = Gtk.Button.new_with_mnemonic("_About")
        about.connect("clicked", self.show_about)
        header.pack_end(about)
        window.set_titlebar(header)

        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=24)
        window.add(page)
        brand = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 96, 96, True)
        emblem = Gtk.EventBox()
        emblem.get_style_context().add_class("yrl-emblem")
        emblem.set_halign(Gtk.Align.CENTER)
        emblem.add(Gtk.Image.new_from_pixbuf(brand))
        css = Gtk.CssProvider()
        css.load_from_data(b".yrl-emblem { background-color: #111827; border-radius: 12px; }")
        emblem.get_style_context().add_provider(css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        page.pack_start(emblem, False, False, 0)
        self.add_label(page, "Installed client")
        self.add_label(page, "Inspect public build information without connecting to a server. "
                             "Use the existing CLI for sessions; this preview does not sign in.")
        self.check = Gtk.Button.new_with_mnemonic("_Check installed CLI")
        self.check.get_style_context().add_class("suggested-action")
        self.check.set_halign(Gtk.Align.START)
        self.check.connect("clicked", self.check_client)
        page.pack_start(self.check, False, False, 0)
        self.result = self.add_label(page, "No build check has been run.", selectable=True)
        self.result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        window.show_all()

    @staticmethod
    def add_label(parent, text, selectable=False):
        result = Gtk.Label(label=text, xalign=0, wrap=True, selectable=selectable)
        parent.pack_start(result, False, False, 0)
        return result

    def show_about(self, *_):
        if self.about_dialog:
            self.about_dialog.present()
            return
        logo = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 96, 96, True)
        dialog = Gtk.AboutDialog(transient_for=self.window, modal=True,
                                 destroy_with_parent=True, program_name=NAME,
                                 logo=logo, comments="YRL · Linux Desktop Preview")
        self.about_dialog = dialog
        dialog.connect("response", lambda widget, _: widget.destroy())
        dialog.connect("destroy", lambda *_: setattr(self, "about_dialog", None))
        dialog.present()

    def check_client(self, *_):
        window = self.window
        self.check.set_sensitive(False)
        self.result.set_text("Checking the installed CLI…")

        def worker():
            try:
                info = inspect_managed_client()
                source = "clean" if info.clean else "not confirmed clean"
                message = (f"Version: {info.version}\nTarget: {info.target}\n"
                           f"Source: {info.revision} ({source})\nCargo.lock SHA-256: {info.lock}\n"
                           "Reported by this CLI. Server policy and trust were not checked.")
            except BuildInfoError as error:
                message = str(error)

            def finish():
                if self.window is window:
                    self.result.set_text(message)
                    self.check.set_sensitive(True)
                return GLib.SOURCE_REMOVE
            GLib.idle_add(finish)

        threading.Thread(target=worker, name="yrl-build-info").start()


if __name__ == "__main__":
    if not Gtk.init_check()[0]:
        sys.exit("YRL Desktop Preview requires a graphical GTK session.")
    sys.exit(Desktop().run(sys.argv))
