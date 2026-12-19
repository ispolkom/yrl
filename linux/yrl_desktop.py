#!/usr/bin/python3
"""Native GTK 3 desktop preview with an optional managed session helper."""
import sys
import threading
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

from build_info import BuildInfoError, inspect_managed_client
from connection_profile import ConnectionProfile, ProfileError
from desktop_worker import Worker, managed_worker, settings_frame, wipe
from session_state import Phase, SessionState

NAME = "YANDI Remote Link"
APP_ID = "org.yrl.desktop"
LOCAL_DATA = Path(__file__).resolve().parent
LOGO = LOCAL_DATA.parent / "docs" / "ux" / "yandi-node-logo.png"
if not LOGO.is_file():
    LOGO = LOCAL_DATA / "yandi-node-logo.png"


class Desktop(Gtk.Application):
    def __init__(self, *, worker_detector=managed_worker):
        super().__init__(application_id=APP_ID)
        self.worker_detector = worker_detector
        self.session = SessionState()
        self.worker = None
        self.closing = False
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
        window.connect("delete-event", self.close_window)
        window.connect("destroy", self.destroy_window)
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
        self.add_session_form(page)
        self.add_label(page, "Installed client")
        self.add_label(page, "Inspect public build information without connecting to a server.")
        self.check = Gtk.Button.new_with_mnemonic("_Check installed CLI")
        self.check.get_style_context().add_class("suggested-action")
        self.check.set_halign(Gtk.Align.START)
        self.check.connect("clicked", self.check_client)
        page.pack_start(self.check, False, False, 0)
        self.result = self.add_label(page, "No build check has been run.", selectable=True)
        self.result.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        window.show_all()

    def add_profile_form(self, page):
        self.add_label(page, "Connection settings")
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
        self.profile_result = self.add_label(page, "Not checked. Format checks never connect.")
        for field in self.profile_fields:
            field.connect("changed", self.profile_edited)
            field.connect("activate", self.check_profile)

    def profile_edited(self, *_):
        self.profile_result.set_text("Not checked. Format checks never connect.")

    def check_profile(self, *_):
        try:
            ConnectionProfile.parse(*(field.get_text() for field in self.profile_fields))
        except ProfileError as error:
            self.profile_result.set_text(str(error))
        else:
            self.profile_result.set_text("Format valid. Server and keys have not been verified.")

    def add_session_form(self, page):
        self.add_label(page, "Sign in with a password")
        if self.worker_detector() is None:
            self.session_result = self.add_label(page,
                "This UI-only preview has no installed session helper.")
            return
        grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        page.pack_start(grid, False, False, 0)
        self.identity = Gtk.Entry(placeholder_text="Absolute path to the device identity folder",
                                  hexpand=True, width_chars=20)
        self.account = Gtk.Entry()
        self.password = Gtk.Entry(visibility=False, input_purpose=Gtk.InputPurpose.PASSWORD)
        for row, (title, field) in enumerate((
            ("_Device identity", self.identity), ("Acco_unt", self.account),
            ("_Password", self.password),
        )):
            label = Gtk.Label.new_with_mnemonic(title)
            label.set_xalign(0)
            label.set_mnemonic_widget(field)
            grid.attach(label, 0, row, 1, 1)
            grid.attach(field, 1, row, 1, 1)
        self.password.connect("activate", self.start_session)
        buttons = Gtk.Box(spacing=8)
        page.pack_start(buttons, False, False, 0)
        self.sign_in = Gtk.Button.new_with_mnemonic("_Sign in")
        self.sign_in.get_style_context().add_class("suggested-action")
        self.sign_in.connect("clicked", self.start_session)
        self.stop_button = Gtk.Button.new_with_mnemonic("_Cancel / disconnect")
        self.stop_button.connect("clicked", self.stop_session)
        self.stop_button.set_sensitive(False)
        buttons.add(self.sign_in)
        buttons.add(self.stop_button)
        self.session_result = self.add_label(page, "Not signed in. Settings are not saved.")

    def set_active(self, active):
        self.sign_in.set_sensitive(not active)
        self.stop_button.set_sensitive(active)
        for field in [*self.profile_fields, self.identity, self.account, self.password]:
            field.set_sensitive(not active)
        self.profile_check.set_sensitive(not active)

    def start_session(self, *_):
        if self.session.phase is not Phase.IDLE or self.closing:
            return
        path = self.worker_detector()
        if path is None:
            self.password.set_text("")
            self.session_result.set_text("The installed session helper is unavailable.")
            return
        raw = bytearray()
        try:
            profile = ConnectionProfile.parse(*(field.get_text() for field in self.profile_fields))
            raw = bytearray(self.password.get_text(), "utf-8")
            frame = settings_frame(profile, self.identity.get_text(), self.account.get_text(), len(raw))
        except (ProfileError, ValueError) as error:
            wipe(raw)
            self.session_result.set_text(str(error))
            return
        finally:
            self.password.set_text("")
        attempt = self.session.begin()
        self.hold()
        self.set_active(True)
        self.session_result.set_text("Signing in…")
        try:
            self.worker = Worker(path, frame, raw,
                lambda: GLib.idle_add(self.session_authenticated, attempt),
                lambda result: GLib.idle_add(self.session_finished, attempt, result))
        except (OSError, RuntimeError):
            wipe(raw)
            self.session_finished(attempt, "worker-unavailable")

    def session_authenticated(self, attempt):
        if self.session.authenticated(attempt) and self.window is not None:
            self.session_result.set_text("Signed in. Both server identities were verified.")
        return GLib.SOURCE_REMOVE

    def session_finished(self, attempt, result):
        was_stopping = self.session.phase is Phase.STOPPING
        if not self.session.stopped(attempt):
            return GLib.SOURCE_REMOVE
        self.worker = None
        self.release()
        if self.window is not None:
            if self.closing:
                self.window.destroy()
            else:
                messages = {
                    "invalid-settings": "Check the connection settings.",
                    "identity-unavailable": "Could not load the device identity folder.",
                    "connection-failed": "Could not connect or verify the pinned keys.",
                    "profile-store-unavailable": "Could not read or save this identity’s local security profile. Ask your administrator to check the identity folder; do not delete the security profile.",
                    "authentication-failed": "Sign-in failed or timed out.",
                    "stopped-locally": "Stopped locally. Server cleanup was not confirmed.",
                    "session-ended": "The session ended.",
                }
                if was_stopping:
                    result = "stopped-locally"
                self.session_result.set_text(messages.get(result, "The session helper could not complete the request."))
                self.set_active(False)
        return GLib.SOURCE_REMOVE

    def stop_session(self, *_):
        if self.session.request_stop() is not None:
            self.stop_button.set_sensitive(False)
            self.session_result.set_text("Stopping locally…")
            if self.worker is not None:
                self.worker.stop()

    def close_window(self, *_):
        if self.session.phase is Phase.IDLE:
            return False
        self.closing = True
        self.stop_session()
        return True

    def destroy_window(self, *_):
        self.window = None
        if self.worker is not None:
            self.session.request_stop()
            self.worker.stop()
        self.closing = False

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
