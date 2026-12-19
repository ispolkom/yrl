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
from connection_profile import ConnectionProfile, ProfileError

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
        window.set_default_size(680, 640)
        window.set_icon_from_file(str(LOGO))
        window.connect("destroy", lambda *_: setattr(self, "window", None))
        header = Gtk.HeaderBar(title=NAME, subtitle="YRL · Linux Desktop Preview",
                               show_close_button=True)
        about = Gtk.Button.new_with_mnemonic("_About")
        about.connect("clicked", self.show_about)
        header.pack_end(about)
        window.set_titlebar(header)

        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=24)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroll.add(page)
        window.add(scroll)
        brand = GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 96, 96, True)
        emblem = Gtk.EventBox()
        emblem.get_style_context().add_class("yrl-emblem")
        emblem.set_halign(Gtk.Align.CENTER)
        emblem.add(Gtk.Image.new_from_pixbuf(brand))
        css = Gtk.CssProvider()
        css.load_from_data(b".yrl-emblem { background-color: #111827; border-radius: 12px; }")
        emblem.get_style_context().add_provider(css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        page.pack_start(emblem, False, False, 0)
        self.add_profile_form(page)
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

    def add_profile_form(self, page):
        self.add_label(page, "Connection settings · offline")
        grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        page.pack_start(grid, False, False, 0)
        self.profile_fields = []
        for row, (label, placeholder) in enumerate((
            ("_Host", "server.example.org or IPv6 address"),
            ("_TCP port", "Required"),
            ("_UDP port", "Optional"),
            ("_SPA port", "Optional"),
            ("_Gatekeeper public key", "64 hexadecimal digits"),
            ("_Executor public key", "64 hexadecimal digits"),
        )):
            field = Gtk.Entry(placeholder_text=placeholder,
                              hexpand=True, width_chars=20)
            title = Gtk.Label.new_with_mnemonic(label)
            title.set_xalign(0)
            title.set_mnemonic_widget(field)
            grid.attach(title, 0, row, 1, 1)
            grid.attach(field, 1, row, 1, 1)
            self.profile_fields.append(field)
        self.profile_check = Gtk.Button.new_with_mnemonic("_Validate settings")
        self.profile_check.set_halign(Gtk.Align.START)
        self.profile_check.connect("clicked", self.check_profile)
        page.pack_start(self.profile_check, False, False, 0)
        self.profile_result = self.add_label(page, "Not checked. This form does not connect.")
        for field in self.profile_fields:
            field.connect("changed", self.profile_edited)
            field.connect("activate", self.check_profile)

    def profile_edited(self, *_):
        self.profile_result.set_text("Not checked. This form does not connect.")

    def check_profile(self, *_):
        try:
            ConnectionProfile.parse(*(field.get_text() for field in self.profile_fields))
        except ProfileError as error:
            self.profile_result.set_text(str(error))
        else:
            self.profile_result.set_text("Format valid. Server and keys have not been verified.")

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
