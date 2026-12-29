"""Exercise the actual GIO request lifecycle on a disposable D-Bus session."""
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from gi.repository import Gio, GLib

from desktop_portal import MONITOR, OBJECT, REQUEST, SCREENCAST, SERVICE, SESSION
from desktop_portal import ScreenCastPortal, ScreenCastUnavailable, variant

INTROSPECTION = f"""
<node>
  <interface name="{SCREENCAST}">
    <property name="version" type="u" access="read"/>
    <property name="AvailableSourceTypes" type="u" access="read"/>
    <method name="CreateSession"><arg type="a{{sv}}" direction="in"/><arg type="o" direction="out"/></method>
    <method name="SelectSources"><arg type="o" direction="in"/><arg type="a{{sv}}" direction="in"/><arg type="o" direction="out"/></method>
    <method name="Start"><arg type="o" direction="in"/><arg type="s" direction="in"/><arg type="a{{sv}}" direction="in"/><arg type="o" direction="out"/></method>
    <method name="OpenPipeWireRemote"><arg type="o" direction="in"/><arg type="a{{sv}}" direction="in"/><arg type="h" direction="out"/></method>
  </interface>
</node>
"""


def fixture(mode):
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    info = Gio.DBusNodeInfo.new_for_xml(INTROSPECTION)
    loop = GLib.MainLoop()

    def emit_closed(session):
        bus.emit_signal(None, session, SESSION, "Closed", variant("(a{sv})", ({},)))
        return GLib.SOURCE_REMOVE

    def call(conn, sender, _path, _iface, method, params, invocation):
        args = params.unpack()
        if method == "OpenPipeWireRemote":
            assert mode in ("granted", "revoked_local")
            descriptors = Gio.UnixFDList.new()
            fd = os.open("/dev/null", os.O_RDONLY)
            try:
                index = descriptors.append(fd)
            finally:
                os.close(fd)
            invocation.return_value_with_unix_fd_list(variant("(h)", (index,)), descriptors)
            if mode == "granted":
                GLib.timeout_add(200, emit_closed, args[0])
            return
        options = args[-1]
        unique = sender[1:].replace(".", "_")
        request = f"{OBJECT}/request/{unique}/{options['handle_token']}"
        result = {}
        code = 0
        if method == "CreateSession":
            result["session_handle"] = variant("s", f"{OBJECT}/session/{unique}/{options['session_handle_token']}")
        elif method == "SelectSources":
            assert options == {"handle_token": options["handle_token"], "types": MONITOR,
                               "multiple": False, "persist_mode": 0}
        elif method == "Start":
            streams = [(45, {"source_type": variant("u", MONITOR)})]
            if mode == "multiple":
                streams += [(46, {"source_type": variant("u", MONITOR)})]
            if mode == "denied":
                code = 1
            result["streams"] = variant("a(ua{sv})", streams)
        # Deliver the result before the pending method response is dispatched.
        conn.emit_signal(sender, request, REQUEST, "Response", variant("(ua{sv})", (code, result)))
        invocation.return_value(variant("(o)", (request,)))

    def property_value(_conn, _sender, _path, _iface, prop):
        return variant("u", (3 if mode == "obsolete" else 4) if prop == "version" else MONITOR)

    bus.register_object(OBJECT, info.interfaces[0], call, property_value, None)
    ownership = Gio.bus_own_name_on_connection(bus, SERVICE, Gio.BusNameOwnerFlags.NONE,
                                               lambda *_: print("READY", flush=True), None)
    try:
        loop.run()
    finally:
        Gio.bus_unown_name(ownership)


class PortalTest(unittest.TestCase):
    def service(self, mode):
        process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--fixture", mode],
                                   stdout=subprocess.PIPE, text=True)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.wait, 4)
        self.addCleanup(process.terminate)
        self.assertEqual(process.stdout.readline().strip(), "READY")

    def denied(self, mode):
        self.service(mode)
        endings = []
        portal = ScreenCastPortal(lambda: True, endings.append)
        with self.assertRaises(ScreenCastUnavailable):
            portal.start("")
        self.assertIsNone(portal.stream)
        self.assertTrue(portal.closed)
        self.assertEqual(len(endings), 1)

    def test_denial(self):
        self.denied("denied")

    def test_wrong_number_of_monitors(self):
        self.denied("multiple")

    def test_obsolete_api(self):
        self.denied("obsolete")

    def test_grant_and_portal_withdrawal(self):
        self.service("granted")
        endings = []
        portal = ScreenCastPortal(lambda: True, endings.append)
        stream = portal.start("")
        self.assertEqual(stream.node_id, 45)
        os.fstat(stream.fd)
        deadline = time.monotonic() + 2
        while not portal.closed and time.monotonic() < deadline:
            GLib.MainContext.default().iteration(False)
            time.sleep(0.01)
        with self.assertRaises(OSError):
            os.fstat(stream.fd)
        self.assertEqual(endings, ["portal closed screen-cast session"])
        portal.close("again")
        self.assertEqual(len(endings), 1)
        with self.assertRaises(ScreenCastUnavailable):
            portal.start("")

    def test_local_revoke_without_network_or_portal_response(self):
        self.service("revoked_local")
        endings = []
        portal = ScreenCastPortal(lambda: True, endings.append)
        stream = portal.start("")
        portal.close("local revoke")
        self.assertTrue(portal.closed)
        self.assertEqual(endings, ["local revoke"])
        with self.assertRaises(OSError):
            os.fstat(stream.fd)

    def test_absence_of_visible_local_consent_blocks_request(self):
        self.service("revoked_local")
        portal = ScreenCastPortal(lambda: False, lambda _msg: None)
        with self.assertRaises(ScreenCastUnavailable):
            portal.start("")
        self.assertIsNone(portal.session)
        self.assertIsNone(portal.stream)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture":
        fixture(sys.argv[2])
    else:
        unittest.main(verbosity=2)
