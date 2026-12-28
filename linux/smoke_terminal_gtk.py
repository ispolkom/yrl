"""Offline GTK checks for the optional local terminal-mode bridge."""
from pathlib import Path
import codecs
import struct
import sys
import tempfile
import time
import unittest

from terminal_bridge import HELLO
from terminal_frames import Command, Event, encode
from yrl_desktop import Desktop, GLib, Phase


class TerminalGtkSmoke(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def wait(self, condition):
        context = GLib.MainContext.default()
        deadline = time.monotonic() + 5
        while not condition() and time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            time.sleep(.005)
        self.assertTrue(condition(), "GTK terminal transition timed out")

    def destroy(self):
        if self.app.window is not None:
            self.app.window.destroy()
        self.wait(lambda: self.app.session.phase is Phase.IDLE)

    def start(self, worker):
        self.app = Desktop(worker_detector=lambda: worker)
        self.assertTrue(self.app.register())
        self.app.activate()
        self.addCleanup(self.destroy)
        host, tcp, udp, spa, gate, executor = self.app.profile_fields
        for field, text in ((host, "192.0.2.1"), (tcp, "2222"),
                            (gate, "01" * 32), (executor, "02" * 32),
                            (self.app.account, "fixture"), (self.app.password, "synthetic-only"),
                            (self.app.identity, str(self.directory / "missing"))):
            field.set_text(text)
        self.app.terminal_mode.set_active(True)
        self.app.sign_in.emit("clicked")
        self.assertFalse(self.app.terminal_open.get_sensitive())
        self.assertFalse(self.app.terminal_resize.get_sensitive())
        self.app.terminal_resize.emit("clicked")
        self.assertEqual(self.app.password.get_text(), "")

    def test_real_worker_missing_identity(self):
        self.start(WORKER)
        self.wait(lambda: self.app.session.phase is Phase.IDLE)
        self.assertEqual(self.app.session_result.get_text(), "Could not load the device identity folder.")
        self.assertFalse(self.app.terminal_open.get_sensitive())
        self.assertTrue(self.app.sign_in.get_sensitive())

    def test_output_can_be_read_without_jumping(self):
        self.app = Desktop(worker_detector=lambda: WORKER)
        self.assertTrue(self.app.register())
        self.app.activate()
        self.addCleanup(self.destroy)
        self.app.terminal_utf8 = codecs.getincrementaldecoder("utf-8")("replace")
        self.app.terminal_panel.set_visible(True)
        self.assertFalse(self.app.terminal_latest.get_sensitive())
        viewport = self.app.terminal_scroller.get_vadjustment()

        def bottom():
            return max(viewport.get_lower(), viewport.get_upper() - viewport.get_page_size())

        self.app.terminal_text(b"older output\n" * 100)
        self.wait(lambda: bottom() > 0 and viewport.get_value() >= bottom() - 1)
        self.assertTrue(self.app.terminal_latest.get_sensitive())

        viewport.set_value(viewport.get_lower())
        buf = self.app.terminal_view.get_buffer()
        buf.select_range(buf.get_start_iter(), buf.get_iter_at_offset(5))
        self.app.terminal_text(b"new output\n" * 30)
        start, end = buf.get_selection_bounds()
        self.assertEqual(buf.get_text(start, end, True), "older")
        self.wait(lambda: bottom() > 0)
        self.assertLessEqual(viewport.get_value(), viewport.get_lower() + 1)

        buf.place_cursor(buf.get_end_iter())
        viewport.set_value(viewport.get_lower())
        limit_before = bottom()
        self.app.terminal_text(b"more output\n" * 30)
        self.wait(lambda: bottom() > limit_before)
        self.assertLessEqual(viewport.get_value(), viewport.get_lower() + 1)

        self.app.terminal_latest.emit("clicked")
        self.wait(lambda: viewport.get_value() >= bottom() - 1)
        limit_before = bottom()
        self.app.terminal_text(b"still following\n" * 30)
        self.wait(lambda: bottom() > limit_before and viewport.get_value() >= bottom() - 1)

        self.app.terminal_text(b"z" * 40000)
        self.assertEqual(buf.get_char_count(), 32768)

    def test_explicit_open_plain_text_and_remote_exit(self):
        fixture = self.directory / "fixture"
        recorded = self.directory / "transcript-commands"
        pending_utf8 = "Я".encode()
        first = encode(Event.OUTPUT, b"\x1b[31m<literal>\xe2\x80\xae" + pending_utf8[:1])
        second = encode(Event.OUTPUT, pending_utf8[1:] + b"\n")
        exit_frame = encode(Event.EXIT, struct.pack("!i", 9)) + encode(Event.SESSION_END, b"\x06")
        fixture.write_text(f"""#!/usr/bin/python3
import sys
from pathlib import Path
inp=sys.stdin.buffer
out=sys.stdout.buffer
assert inp.read(8)=={HELLO!r}
out.write({HELLO!r}); out.flush()
h=inp.read(8)
assert h[:4]==b'YRLD'
n=int.from_bytes(h[4:6],'big')+int.from_bytes(h[6:8],'big')
assert len(inp.read(n))==n
out.write({encode(Event.AUTHENTICATED)!r}); out.flush()
command=inp.read(7)
assert command=={encode(Command.OPEN, struct.pack("!HH", 31, 101))!r}
out.write({first + second!r}); out.flush()
commands=inp.read(7+3+4+3+1+3)
Path({str(recorded)!r}).write_bytes(command+commands)
out.write({exit_frame!r}); out.flush()
""", encoding="utf-8")
        fixture.chmod(0o700)
        self.start(fixture)
        self.wait(lambda: self.app.terminal_open.get_sensitive())
        self.assertFalse(self.app.terminal_input.get_sensitive())
        self.assertFalse(self.app.terminal_resize.get_sensitive())
        self.app.terminal_rows.set_value(31)
        self.app.terminal_columns.set_value(101)
        self.app.terminal_open.emit("clicked")
        self.assertFalse(self.app.terminal_resize.get_sensitive())
        self.app.terminal_resize.emit("clicked")
        self.wait(lambda: self.app.terminal_received)
        self.assertTrue(self.app.terminal_resize.get_sensitive())
        self.app.terminal_rows.set_text("45")
        self.app.terminal_columns.set_text("132")
        self.app.terminal_resize.emit("clicked")
        self.assertIn("size requested", self.app.terminal_note.get_text())
        self.app.terminal_input.set_text("abc")
        self.app.terminal_input.emit("activate")
        self.app.terminal_interrupt.emit("clicked")
        self.app.terminal_close.emit("clicked")
        self.assertFalse(self.app.terminal_resize.get_sensitive())
        self.app.terminal_resize.emit("clicked")
        self.wait(lambda: self.app.session.phase is Phase.IDLE)
        buf = self.app.terminal_view.get_buffer()
        self.assertEqual(buf.get_text(buf.get_start_iter(), buf.get_end_iter(), True),
                         "␛[31m<literal>Я\n")
        self.assertEqual(self.app.terminal_note.get_text(), "Remote terminal exited (status 9).")
        self.assertEqual(recorded.read_bytes(),
                         encode(Command.OPEN, struct.pack("!HH", 31, 101))
                         + encode(Command.RESIZE, struct.pack("!HH", 45, 132))
                         + encode(Command.INPUT, b"abc\n") + encode(Command.INPUT, b"\x03")
                         + encode(Command.CLOSE))
        self.assertTrue(self.app.sign_in.get_sensitive())
        self.assertFalse(self.app.terminal_input.get_sensitive())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: smoke_terminal_gtk.py PATH-TO-YRL-DESKTOP-WORKER TEST-NAME")
    WORKER = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
