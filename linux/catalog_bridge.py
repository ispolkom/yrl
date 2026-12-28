"""One read-only directory session using the negotiated local catalog pipe."""
import queue
import struct
import time

from remote_catalog import MAX_PATH, MAX_RESULT, RemoteCatalog
from terminal_bridge import TerminalBridge
from terminal_frames import CatalogEvent, FrameError


class CatalogBridge(TerminalBridge):
    _hello_bytes = b"YRLF\0\x01\0\0"
    _events_type = CatalogEvent

    def __init__(self, *args, **kwargs):
        self._catalog_deadline = None
        self._length = None
        self._bytes = bytearray()
        super().__init__(*args, **kwargs)

    def submit(self, raw_path):
        if not isinstance(raw_path, bytes) or not 1 <= len(raw_path) <= MAX_PATH or b"\0" in raw_path:
            return False
        with self._lock:
            if not self._available_locked():
                return False
            try:
                self._outgoing.put_nowait(struct.pack("!BH", 5, len(raw_path)) + raw_path)
            except queue.Full:
                return False
            self._catalog_deadline = time.monotonic() + 19
            self._wake_locked()
            return True

    def _available_locked(self):
        return (self._final is None and self._authenticated and not self._stop.is_set()
                and self._catalog_deadline is None)

    def _operation_deadline(self):
        with self._lock:
            return self._catalog_deadline

    def _event(self, kind, data):
        with self._lock:
            if kind is CatalogEvent.AUTHENTICATED:
                if self._authenticated:
                    raise FrameError("duplicate catalog authentication notice")
                self._authenticated = True
                self._publish(kind, None)
                return
            if not self._authenticated or self._catalog_deadline is None:
                raise FrameError("unexpected catalog event")
            if kind is CatalogEvent.BEGIN and self._length is None:
                size, = struct.unpack("!I", data)
                if not 9 <= size <= MAX_RESULT:
                    raise FrameError("catalog size outside limits")
                self._length = size
            elif (kind is CatalogEvent.DATA and self._length is not None
                  and len(self._bytes) + len(data) <= self._length):
                self._bytes.extend(data)
            elif (kind is CatalogEvent.COMPLETE and self._length is not None
                  and len(self._bytes) == self._length):
                self._publish(kind, RemoteCatalog.decode(bytes(self._bytes)))
                self._clear_request()
            elif kind is CatalogEvent.REFUSED and self._length is None and data[0] in (1, 2):
                self._publish(kind, data[0])
                self._clear_request()
            else:
                raise FrameError("invalid catalog reply")

    def _clear_request(self):
        self._catalog_deadline = None
        self._length = None
        self._bytes.clear()

    def _publish(self, kind, value):
        try:
            self._incoming.put_nowait((kind, value))
        except queue.Full:
            raise FrameError("catalog event queue full") from None
