#!/usr/bin/python3
"""Native GTK 3 desktop preview with an optional managed session helper."""
import codecs
import struct
import sys
import unicodedata
import threading
from pathlib import Path

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, GLib, Gtk, Pango

from catalog_bridge import CatalogBridge
from catalog_pane import CatalogPane, install_catalog_theme
from build_info import BuildInfoError, inspect_managed_client
from connection_profile import ConnectionProfile, ProfileError
from desktop_worker import Worker, managed_worker, settings_frame, wipe
from session_state import Phase, SessionState
from terminal_bridge import TerminalBridge
from terminal_frames import CatalogEvent, Command, Event, FrameError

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
        self.terminal_active = False
        self.catalog_active = False
        self.terminal_requested = False
        self.terminal_received = False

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
        header.get_style_context().add_class('yrl-catalog-header')
        window.set_titlebar(header)
        self.catalog_theme = install_catalog_theme(window.get_screen())

        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=24)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        scroll.add(page)
        self.workspace_stack = Gtk.Stack()
        self.workspace_stack.add_named(scroll, "connection")
        window.add(self.workspace_stack)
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
        self.terminal_mode = Gtk.CheckButton.new_with_mnemonic("Sign in for _terminal preview")
        self.terminal_mode.set_tooltip_text("Optional. Uses the same sign-in and opens nothing automatically.")
        page.pack_start(self.terminal_mode, False, False, 0)
        self.catalog_mode = Gtk.CheckButton.new_with_mnemonic("Sign in for _files preview")
        self.catalog_mode.set_tooltip_text("Read-only server directory. Use a separate sign-in choice for the terminal.")
        self.terminal_mode.connect("toggled", self.exclusive_mode, self.catalog_mode)
        self.catalog_mode.connect("toggled", self.exclusive_mode, self.terminal_mode)
        page.pack_start(self.catalog_mode, False, False, 0)
        self.add_terminal_view(page)
        self.catalog_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.catalog_panel.get_style_context().add_class("yrl-catalog-workspace")
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=18)
        self.catalog_panel.pack_start(content, True, True, 0)
        bar = Gtk.Box(spacing=8)
        content.pack_start(bar, False, False, 0)
        bar.pack_start(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(str(LOGO), 36, 36, True)), False, False, 0)
        self.catalog_note = Gtk.Label(label="Remote files · read-only", xalign=0, wrap=True)
        bar.pack_start(self.catalog_note, True, True, 0)
        self.catalog_stop = Gtk.Button.new_with_label("Disconnect")
        self.catalog_stop.connect("clicked", self.stop_session)
        bar.pack_end(self.catalog_stop, False, False, 0)
        self.catalog_pane = CatalogPane("Сервер", self.request_catalog)
        self.catalog_pane.set_size_request(-1, 260)
        content.pack_start(self.catalog_pane, True, True, 0)
        self.workspace_stack.add_named(self.catalog_panel, "catalog")
        self.catalog_panel.show_all()
        self.catalog_panel.set_no_show_all(True)
        self.catalog_panel.hide()
        self.workspace_stack.set_visible_child_name("connection")

    @staticmethod
    def exclusive_mode(active, other):
        if active.get_active():
            other.set_active(False)

    def request_catalog(self, raw_path):
        if (self.session.phase is Phase.CONNECTED and isinstance(self.worker, CatalogBridge)
                and self.worker.submit(raw_path)):
            self.catalog_pane.set_busy(True)
            self.catalog_note.set_text("Reading the remote directory…")

    def poll_catalog(self, attempt, bridge):
        if self.worker is not bridge:
            return GLib.SOURCE_REMOVE
        for kind, data in bridge.drain():
            if self.window is None or self.session.phase is Phase.STOPPING:
                continue
            if kind is CatalogEvent.AUTHENTICATED:
                self.session_authenticated(attempt)
                if self.session.phase is Phase.CONNECTED:
                    self.catalog_stop.set_sensitive(True)
                    self.catalog_panel.show()
                    self.workspace_stack.set_visible_child_name("catalog")
                    self.request_catalog(b".")
            elif self.session.phase is Phase.CONNECTED:
                self.catalog_pane.set_busy(False)
                if kind is CatalogEvent.COMPLETE:
                    self.catalog_pane.set_catalog(data)
                    self.catalog_note.set_text("Remote files · read-only")
                elif kind is CatalogEvent.REFUSED:
                    self.catalog_note.set_text(
                        "Directory exceeds the preview limit." if data == 2
                        else "Directory not available. Check access and connection.")
        if bridge.finished is not None:
            return self.session_finished(attempt, bridge.finished)
        return GLib.SOURCE_CONTINUE

    def add_terminal_view(self, page):
        panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.terminal_panel = panel
        panel.set_no_show_all(True)
        page.pack_start(panel, True, True, 0)
        self.terminal_note = self.add_label(panel, "Remote terminal preview · plain text only")
        self.terminal_open = Gtk.Button.new_with_mnemonic("_Open remote terminal")
        self.terminal_open.connect("clicked", self.open_terminal)
        panel.pack_start(self.terminal_open, False, False, 0)
        geometry = Gtk.Box(spacing=8)
        panel.pack_start(geometry, False, False, 0)
        self.terminal_rows = self.add_terminal_dimension(geometry, "_Rows", 24)
        self.terminal_columns = self.add_terminal_dimension(geometry, "_Columns", 80)
        self.terminal_resize = Gtk.Button.new_with_mnemonic("_Apply terminal size")
        self.terminal_resize.set_tooltip_text("Request a new remote terminal size without sending a command.")
        self.terminal_resize.connect("clicked", self.resize_terminal)
        geometry.pack_start(self.terminal_resize, False, False, 0)
        self.terminal_view = Gtk.TextView(editable=False, cursor_visible=False,
                                          monospace=True, wrap_mode=Gtk.WrapMode.CHAR)
        self.terminal_view.get_accessible().set_name("Remote terminal output")
        self.terminal_scroller = Gtk.ScrolledWindow(min_content_height=180)
        self.terminal_scroller.add(self.terminal_view)
        panel.pack_start(self.terminal_scroller, True, True, 0)
        self.terminal_follow = True
        self.terminal_scrolling = False
        self.terminal_scroll_pending = False
        viewport = self.terminal_scroller.get_vadjustment()
        viewport.connect("changed", self.terminal_layout_changed)
        viewport.connect("value-changed", self.terminal_position_changed)
        self.terminal_latest = Gtk.Button.new_with_mnemonic("Jump to _latest output")
        self.terminal_latest.set_halign(Gtk.Align.END)
        self.terminal_latest.set_sensitive(False)
        self.terminal_latest.connect("clicked", self.jump_to_terminal_tail)
        panel.pack_start(self.terminal_latest, False, False, 0)
        row = Gtk.Box(spacing=8)
        panel.pack_start(row, False, False, 0)
        self.terminal_input = Gtk.Entry(placeholder_text="Type a line and press Enter", max_length=1024)
        self.terminal_input.get_accessible().set_name("Remote terminal input")
        self.terminal_input.connect("activate", self.send_terminal_line)
        row.pack_start(self.terminal_input, True, True, 0)
        self.terminal_interrupt = Gtk.Button(label="Ctrl+C")
        self.terminal_interrupt.connect("clicked", self.interrupt_terminal)
        row.pack_start(self.terminal_interrupt, False, False, 0)
        self.terminal_close = Gtk.Button(label="Close terminal")
        self.terminal_close.connect("clicked", self.close_terminal)
        row.pack_start(self.terminal_close, False, False, 0)
        for widget in panel.get_children():
            widget.show_all()
        self.terminal_controls(False, False)

    @staticmethod
    def add_terminal_dimension(box, title, initial):
        field = Gtk.SpinButton.new_with_range(1, 1000, 1)
        field.set_numeric(True)
        field.set_update_policy(Gtk.SpinButtonUpdatePolicy.IF_VALID)
        field.set_value(initial)
        label = Gtk.Label.new_with_mnemonic(title)
        label.set_mnemonic_widget(field)
        box.pack_start(label, False, False, 0)
        box.pack_start(field, False, False, 0)
        return field

    def terminal_dimensions(self):
        # A click can happen while an edited value is still in the spin
        # entry. Commit it before encoding the local message.
        for field in (self.terminal_rows, self.terminal_columns):
            field.update()
        return struct.pack("!HH", self.terminal_rows.get_value_as_int(),
                           self.terminal_columns.get_value_as_int())

    def terminal_controls(self, opening, input_enabled):
        self.terminal_open.set_sensitive(opening)
        self.terminal_rows.set_sensitive(opening or input_enabled)
        self.terminal_columns.set_sensitive(opening or input_enabled)
        self.terminal_resize.set_sensitive(input_enabled and self.terminal_received)
        self.terminal_input.set_sensitive(input_enabled)
        self.terminal_interrupt.set_sensitive(input_enabled)
        self.terminal_close.set_sensitive(input_enabled)
        if not input_enabled:
            self.terminal_input.set_text("")

    def open_terminal(self, *_):
        if (self.terminal_active and self.session.phase is Phase.CONNECTED
                and not self.terminal_requested and self.worker is not None
                and self.worker.submit(Command.OPEN, self.terminal_dimensions())):
            self.terminal_requested = True
            self.terminal_note.set_text("Open requested. Waiting for remote terminal output…")
            self.terminal_controls(False, True)
            self.terminal_input.grab_focus()

    def resize_terminal(self, *_):
        if (not self.terminal_active or not self.terminal_resize.get_sensitive()
                or self.session.phase is not Phase.CONNECTED or self.worker is None):
            return
        if self.worker.submit(Command.RESIZE, self.terminal_dimensions()):
            self.terminal_note.set_text("Remote size requested; the server does not acknowledge size changes.")
        else:
            self.terminal_note.set_text("Terminal busy or closed. The size request was not sent.")

    def send_terminal_line(self, *_):
        line = self.terminal_input.get_text()
        # One deliberate line per Enter. Embedded controls/line breaks from
        # pasting are not sent as additional submissions.
        if any(unicodedata.category(char).startswith("C") or char in "\u2028\u2029" for char in line):
            self.terminal_note.set_text("Paste one line without control characters.")
            return
        sent = self.submit_terminal_input(line.encode("utf-8") + b"\n")
        if sent:
            self.terminal_input.set_text("")

    def interrupt_terminal(self, *_):
        self.submit_terminal_input(b"\x03")

    def submit_terminal_input(self, data):
        if (not self.terminal_active or not self.terminal_input.get_sensitive()
                or self.session.phase is not Phase.CONNECTED or self.worker is None):
            return False
        try:
            sent = self.worker.submit(Command.INPUT, data)
        except FrameError:
            self.terminal_note.set_text("The line is too long to send.")
            return False
        if not sent:
            self.terminal_note.set_text("Terminal busy or closed. The line was not sent.")
        return sent

    def close_terminal(self, *_):
        if (self.terminal_active and self.session.phase is Phase.CONNECTED
                and self.worker is not None and self.worker.submit(Command.CLOSE)):
            self.terminal_controls(False, False)
            self.terminal_note.set_text("Close requested. Waiting for the session to finish…")

    def terminal_text(self, data, final=False):
        text = self.terminal_utf8.decode(data, final)
        # Keep payload strictly as text. No VTE commands, markup,
        # clipboard operations, hyperlinks or bidirectional formatting.
        text = "".join(char if char in "\n\t" or not unicodedata.category(char).startswith("C")
                       else "␛" if char == "\x1b" else "" for char in text)
        if text:
            buf = self.terminal_view.get_buffer()
            if buf.get_has_selection():
                self.terminal_follow = False
            buf.insert(buf.get_end_iter(), text)
            excess = buf.get_char_count() - 32768
            if excess > 0:
                buf.delete(buf.get_start_iter(), buf.get_iter_at_offset(excess))
            self.terminal_latest.set_sensitive(True)

    @staticmethod
    def terminal_bottom(viewport):
        return max(viewport.get_lower(), viewport.get_upper() - viewport.get_page_size())

    def terminal_position_changed(self, viewport):
        if not self.terminal_scrolling and not self.terminal_scroll_pending:
            self.terminal_follow = viewport.get_value() >= self.terminal_bottom(viewport) - 1

    def terminal_layout_changed(self, viewport):
        # GTK measures the text in batches. Follow the measured bottom as
        # it grows, without moving the insert cursor or clearing a selection.
        if (self.terminal_follow and not self.terminal_scroll_pending
                and not self.terminal_view.get_buffer().get_has_selection()):
            self.terminal_scroll_pending = True
            GLib.idle_add(self.finish_terminal_layout, viewport, priority=GLib.PRIORITY_LOW)

    def finish_terminal_layout(self, viewport):
        self.terminal_scroll_pending = False
        if (self.window is not None and self.terminal_follow
                and not self.terminal_view.get_buffer().get_has_selection()):
            self.scroll_terminal_to_bottom(viewport)
        return GLib.SOURCE_REMOVE

    def scroll_terminal_to_bottom(self, viewport):
        self.terminal_scrolling = True
        try:
            viewport.set_value(self.terminal_bottom(viewport))
        finally:
            self.terminal_scrolling = False

    def jump_to_terminal_tail(self, *_):
        self.terminal_follow = True
        self.scroll_terminal_to_bottom(self.terminal_scroller.get_vadjustment())

    def poll_terminal(self, attempt, bridge):
        if self.worker is not bridge:
            return GLib.SOURCE_REMOVE
        for kind, data in bridge.drain():
            if self.window is None or self.session.phase is Phase.STOPPING:
                continue
            if kind is Event.AUTHENTICATED:
                self.session_authenticated(attempt)
                if self.session.phase is Phase.CONNECTED:
                    self.terminal_controls(True, False)
                    self.terminal_note.set_text("Signed in. Choose Open remote terminal to continue.")
            elif self.session.phase is Phase.CONNECTED:
                if kind is Event.OUTPUT:
                    if not self.terminal_received:
                        self.terminal_received = True
                        self.terminal_resize.set_sensitive(self.terminal_input.get_sensitive())
                        self.terminal_note.set_text("Remote terminal output · plain text")
                    self.terminal_text(data)
                elif kind in (Event.EXIT, Event.FAILED, Event.LOST):
                    self.terminal_text(b"", final=True)
                    self.terminal_controls(False, False)
                    if kind is Event.EXIT:
                        self.terminal_note.set_text(f"Remote terminal exited (status {struct.unpack('!i', data)[0]}).")
                    elif kind is Event.LOST:
                        self.terminal_note.set_text("Remote terminal session was lost.")
                    else:
                        self.terminal_note.set_text("Remote terminal unavailable. Check your shell permission.")
        if bridge.finished is not None:
            return self.session_finished(attempt, bridge.finished)
        return GLib.SOURCE_CONTINUE

    def set_active(self, active):
        self.sign_in.set_sensitive(not active)
        self.stop_button.set_sensitive(active)
        for field in [*self.profile_fields, self.identity, self.account, self.password]:
            field.set_sensitive(not active)
        self.profile_check.set_sensitive(not active)
        self.terminal_mode.set_sensitive(not active)
        self.catalog_mode.set_sensitive(not active)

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
        self.catalog_active = self.catalog_mode.get_active()
        self.terminal_active = self.terminal_mode.get_active() and not self.catalog_active
        self.catalog_pane.clear()
        self.catalog_pane.set_busy(self.catalog_active)
        self.catalog_panel.hide()
        if self.catalog_active:
            self.catalog_note.set_text("Waiting for sign-in. No directory is open.")
        self.terminal_requested = False
        self.terminal_received = False
        self.terminal_utf8 = codecs.getincrementaldecoder("utf-8")("replace")
        self.terminal_view.get_buffer().set_text("")
        self.terminal_follow = True
        self.terminal_latest.set_sensitive(False)
        self.terminal_controls(False, False)
        self.terminal_panel.set_visible(self.terminal_active)
        if self.terminal_active:
            self.terminal_note.set_text("Waiting for sign-in. No terminal is open.")
        try:
            if self.terminal_active:
                self.worker = TerminalBridge(frame, raw, worker_detector=lambda: path)
                GLib.timeout_add(25, self.poll_terminal, attempt, self.worker)
            elif self.catalog_active:
                self.worker = CatalogBridge(frame, raw, worker_detector=lambda: path)
                GLib.timeout_add(25, self.poll_catalog, attempt, self.worker)
            else:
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
                self.terminal_controls(False, False)
                self.catalog_pane.clear()
                self.workspace_stack.set_visible_child_name("connection")
                self.catalog_panel.hide()
        return GLib.SOURCE_REMOVE

    def stop_session(self, *_):
        if self.session.request_stop() is not None:
            self.stop_button.set_sensitive(False)
            self.terminal_controls(False, False)
            self.catalog_pane.set_busy(True)
            self.catalog_stop.set_sensitive(False)
            if self.catalog_active:
                self.catalog_note.set_text("Disconnecting…")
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
