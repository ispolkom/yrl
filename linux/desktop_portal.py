"""Owner-session adapter for the XDG ScreenCast portal (monitor, view only)."""

from dataclasses import dataclass
import os
import secrets

from gi.repository import Gio, GLib

SERVICE = "org.freedesktop.portal.Desktop"
OBJECT = "/org/freedesktop/portal/desktop"
SCREENCAST = "org.freedesktop.portal.ScreenCast"
REQUEST = "org.freedesktop.portal.Request"
SESSION = "org.freedesktop.portal.Session"
PROPERTIES = "org.freedesktop.DBus.Properties"
MONITOR = 1
TIMEOUT = 4_000


class ScreenCastUnavailable(RuntimeError):
    """The owner session cannot provide a confirmed screen-cast grant."""


def variant(signature, contents):
    return GLib.Variant(signature, contents)


@dataclass(frozen=True)
class PortalStream:
    """The portal adapter owns fd until its grant closes; the consumer may dup it."""

    node_id: int
    fd: int


class ScreenCastPortal:
    def __init__(self, owner_ready, stopped, connection=None):
        self.bus = connection or Gio.bus_get_sync(Gio.BusType.SESSION)
        self.owner_ready = owner_ready
        self.stopped = stopped
        self.owner = self._call(
            "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "GetNameOwner", variant("(s)", (SERVICE,)),
        ).unpack()[0]
        self.session = None
        self.stream = None
        self.closed = False
        self.active_request = None
        self.subscriptions = []
        self.pending_loop = None
        self.announce_source = 0
        self.connection_closed = 0

    def _call(self, destination, path, interface, name, args):
        return self.bus.call_sync(destination, path, interface, name, args, None,
                                  Gio.DBusCallFlags.NO_AUTO_START, TIMEOUT, None)

    def _option(self, name):
        return self._call(self.owner, OBJECT, PROPERTIES, "Get", variant("(ss)", (SCREENCAST, name))).unpack()[0]

    def capabilities(self):
        version = self._option("version")
        sources = self._option("AvailableSourceTypes")
        # v4 permits an explicit nonpersistent request. Source type is checked
        # on the returned stream instead of relying on the picker alone.
        # Version 6 introduces serial-based stream targeting. This adapter
        # only hands the legacy node tuple to callers that support v4/v5.
        if version not in (4, 5) or not sources & MONITOR:
            raise ScreenCastUnavailable("The portal does not offer a nonpersistent monitor grant")
        return {"version": version, "available_source_types": sources}

    def _watch(self, sender, interface, signal, path, arg0, callback):
        return self.bus.signal_subscribe(sender, interface, signal, path, arg0,
                                         Gio.DBusSignalFlags.NONE, callback)

    def _close_handle(self, path, interface):
        self.bus.call(self.owner, path, interface, "Close", None, None,
                      Gio.DBusCallFlags.NO_AUTO_START, TIMEOUT, None, None, None)

    def _owner_ready(self):
        try:
            return bool(self.owner_ready())
        except Exception:
            return False

    def _request(self, method, make_arguments):
        if self.closed or not self._owner_ready():
            raise ScreenCastUnavailable("The local owner session is unavailable")
        token = "yrl_" + secrets.token_hex(16)
        sender = self.bus.get_unique_name()[1:].replace(".", "_")
        path = f"{OBJECT}/request/{sender}/{token}"
        loop = GLib.MainLoop()
        response = []

        def receive(_bus, _sender, _path, _interface, _member, parameters):
            if not response:
                response.append(parameters.unpack())
            loop.quit()

        def expired():
            loop.quit()
            return GLib.SOURCE_CONTINUE

        sub = self._watch(self.owner, REQUEST, "Response", path, None, receive)
        timer = GLib.timeout_add_seconds(30, expired)
        self.pending_loop = loop
        self.active_request = path
        try:
            actual = self._call(self.owner, OBJECT, SCREENCAST, method, make_arguments(token)).unpack()[0]
            if actual != path:
                if isinstance(actual, str) and actual.startswith(f"{OBJECT}/request/{sender}/"):
                    self._close_handle(actual, REQUEST)
                raise ScreenCastUnavailable("The portal returned an unexpected request handle")
            if not response and not self.closed:
                loop.run()
            if self.closed or not response or response[0][0] != 0 or not self._owner_ready():
                raise ScreenCastUnavailable("The screen-cast request ended without a usable grant")
            return response[0][1]
        finally:
            self.bus.signal_unsubscribe(sub)
            GLib.source_remove(timer)
            self.pending_loop = None
            self.active_request = None
            if not response:
                self._close_handle(path, REQUEST)

    def _lost_owner(self, *_):
        self.close("portal owner changed")

    def _portal_closed(self, *_):
        self.close("portal closed screen-cast session")

    def _check_indication(self):
        if not self._owner_ready():
            self.close("local permission or indication unavailable")
            return GLib.SOURCE_REMOVE
        return GLib.SOURCE_CONTINUE

    def start(self, parent_window):
        """Keep the caller's GLib main context running until close.

        owner_ready must reflect active local consent/visibility and screen-lock
        state. Call close immediately on the corresponding local stop signals.
        """
        if self.closed or self.session or not self._owner_ready():
            raise ScreenCastUnavailable("The owner session cannot start screen sharing")
        try:
            self.capabilities()
            self.connection_closed = self.bus.connect("closed", self._lost_owner)
            self.subscriptions.append(self._watch(
                "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                "/org/freedesktop/DBus", SERVICE, self._lost_owner,
            ))
            sender = self.bus.get_unique_name()[1:].replace(".", "_")
            session_token = "yrl_" + secrets.token_hex(16)
            expected = f"{OBJECT}/session/{sender}/{session_token}"
            # Watch before asking, including closure between CreateSession and its reply.
            self.subscriptions.append(self._watch(self.owner, SESSION, "Closed", expected, None, self._portal_closed))
            opts = lambda token: {"handle_token": variant("s", token)}
            self.session = expected
            data = self._request("CreateSession", lambda token: variant("(a{sv})", ({
                **opts(token), "session_handle_token": variant("s", session_token),
            },)))
            if data.get("session_handle") != expected:
                raise ScreenCastUnavailable("The portal returned an unexpected screen-cast session")
            self._request("SelectSources", lambda token: variant("(oa{sv})", (expected, {
                **opts(token), "types": variant("u", MONITOR), "multiple": variant("b", False),
                "persist_mode": variant("u", 0),
            })))
            selected = self._request("Start", lambda token: variant("(osa{sv})", (expected, parent_window, opts(token))))
            streams = selected.get("streams", [])
            if len(streams) != 1 or streams[0][1].get("source_type") != MONITOR or selected.get("restore_token"):
                raise ScreenCastUnavailable("The portal did not confirm exactly one nonpersistent monitor")
            node_id = streams[0][0]
            if not 0 < node_id < 2**32 - 1:
                raise ScreenCastUnavailable("The portal returned an invalid PipeWire node")
            reply, fd_list = self.bus.call_with_unix_fd_list_sync(
                self.owner, OBJECT, SCREENCAST, "OpenPipeWireRemote", variant("(oa{sv})", (expected, {})),
                GLib.VariantType.new("(h)"), Gio.DBusCallFlags.NO_AUTO_START, TIMEOUT, None, None,
            )
            if fd_list is None:
                raise ScreenCastUnavailable("The portal returned no PipeWire descriptor")
            self.stream = PortalStream(node_id, fd_list.get(reply.unpack()[0]))
            if self.closed or not self._owner_ready():
                raise ScreenCastUnavailable("The local owner withdrew the grant")
            self.announce_source = GLib.timeout_add(200, self._check_indication)
            return self.stream
        except Exception:
            self.close("screen-cast admission failed")
            raise

    def close(self, reason):
        if self.closed:
            return
        self.closed = True
        if self.announce_source:
            GLib.source_remove(self.announce_source)
            self.announce_source = 0
        if self.connection_closed:
            self.bus.disconnect(self.connection_closed)
            self.connection_closed = 0
        if self.pending_loop:
            self.pending_loop.quit()
        for sub in self.subscriptions:
            self.bus.signal_unsubscribe(sub)
        self.subscriptions.clear()
        if self.stream:
            os.close(self.stream.fd)
            self.stream = None
        try:
            self.stopped(reason)
        finally:
            if self.session:
                self._close_handle(self.session, SESSION)
                self.session = None


if __name__ == "__main__":
    import json
    import sys

    try:
        # Capability query only. No session, dialog or capture device is opened.
        probe = ScreenCastPortal(owner_ready=lambda: False, stopped=lambda _: None)
        print(json.dumps(probe.capabilities(), sort_keys=True))
    except (GLib.Error, ScreenCastUnavailable) as error:
        print(f"ScreenCast unavailable: {error}", file=sys.stderr)
        sys.exit(1)
