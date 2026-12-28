"""Experimental framing for the optional local desktop PTY mode.

This is not the YRL network protocol. In particular, output is opaque data:
only the worker's outer frame kind can deliver a terminal state transition.
"""
from enum import IntEnum
import struct

_HEADER = struct.Struct("!BH")
READ_SIZE = 4096
MAX_INPUT = 4096
MAX_OUTPUT = 16384
_MAX_BUFFER = _HEADER.size + MAX_OUTPUT + READ_SIZE


class Command(IntEnum):
    OPEN = 1
    INPUT = 2
    RESIZE = 3
    CLOSE = 4


class Event(IntEnum):
    OUTPUT = 17
    EXIT = 18
    FAILED = 19
    LOST = 20
    AUTHENTICATED = 21
    SESSION_END = 22


class CatalogEvent(IntEnum):
    AUTHENTICATED = 21
    SESSION_END = 22
    BEGIN = 23
    DATA = 24
    REFUSED = 25
    COMPLETE = 26


class FilesEvent(IntEnum):
    AUTHENTICATED = 21
    SESSION_END = 22
    BEGIN = 23
    DATA = 24
    REFUSED = 25
    COMPLETE = 26
    DOWNLOAD_PROGRESS = 27
    DOWNLOAD_RESULT = 28
    UPLOAD_SUPPORT = 29
    TRANSPORT_STATE = 30


# CLOSE/FAILED/LOST do not carry text. EXIT carries one signed i32.
_RULES = {
    Command: {Command.OPEN: (4, 4), Command.INPUT: (1, MAX_INPUT),
              Command.RESIZE: (4, 4), Command.CLOSE: (0, 0)},
    Event: {Event.OUTPUT: (1, MAX_OUTPUT), Event.EXIT: (4, 4),
            Event.FAILED: (0, 0), Event.LOST: (0, 0),
            Event.AUTHENTICATED: (0, 0), Event.SESSION_END: (1, 1)},
    CatalogEvent: {CatalogEvent.AUTHENTICATED: (0, 0), CatalogEvent.SESSION_END: (1, 1),
                   CatalogEvent.BEGIN: (4, 4), CatalogEvent.DATA: (1, MAX_OUTPUT),
                   CatalogEvent.REFUSED: (1, 1), CatalogEvent.COMPLETE: (0, 0)},
}
_RULES[FilesEvent] = {FilesEvent(kind): bounds for kind, bounds in _RULES[CatalogEvent].items()}
_RULES[FilesEvent].update({FilesEvent.DOWNLOAD_PROGRESS: (16, 16), FilesEvent.DOWNLOAD_RESULT: (1, 1),
                           FilesEvent.UPLOAD_SUPPORT: (1, 1), FilesEvent.TRANSPORT_STATE: (1, 1)})


class FrameError(ValueError):
    """Fixed local framing error, without payload bytes or contextual text."""


def _validate_payload(direction, kind, payload):
    if direction is Command and kind in (Command.OPEN, Command.RESIZE):
        if not all(1 <= dim <= 1000 for dim in struct.unpack("!HH", payload)):
            raise FrameError("invalid terminal dimensions")
    if direction in (Event, CatalogEvent, FilesEvent) and kind == Event.SESSION_END and not 1 <= payload[0] <= 7:
        raise FrameError("invalid terminal session status")


def encode(kind, payload=b""):
    direction = type(kind)
    if direction not in _RULES or not isinstance(payload, bytes):
        raise FrameError("invalid terminal frame")
    low, high = _RULES[direction][kind]
    if not low <= len(payload) <= high:
        raise FrameError("invalid terminal frame length")
    _validate_payload(direction, kind, payload)
    return _HEADER.pack(kind, len(payload)) + payload


class Decoder:
    """One direction. Read at most READ_SIZE bytes, then drain with pop().

    Drop the connection after any FrameError. No input, output or peer message
    is stored in the raised error; terminal data must not be used as markup,
    authorization, an error message, or a request to operate on the desktop.
    """
    def __init__(self, direction):
        if direction not in _RULES:
            raise FrameError("invalid terminal frame direction")
        self._direction = direction
        self._rules = _RULES[direction]
        self._buffer = bytearray()
        self._offset = 0

    def push(self, chunk):
        if not isinstance(chunk, bytes) or len(chunk) > READ_SIZE:
            raise FrameError("invalid terminal pipe read")
        if len(self._buffer) - self._offset + len(chunk) > _MAX_BUFFER:
            raise FrameError("terminal pipe buffer full")
        if self._offset:
            del self._buffer[:self._offset]
            self._offset = 0
        self._buffer.extend(chunk)

    def pop(self):
        start = self._offset
        if len(self._buffer) - start < _HEADER.size:
            return None
        raw_kind, count = _HEADER.unpack_from(self._buffer, start)
        try:
            kind = self._direction(raw_kind)
        except ValueError:
            raise FrameError("invalid terminal frame kind") from None
        low, high = self._rules[kind]
        if not low <= count <= high:
            raise FrameError("invalid terminal frame length")
        payload_start = start + _HEADER.size
        end = payload_start + count
        if len(self._buffer) < end:
            return None
        payload = bytes(self._buffer[payload_start:end])
        _validate_payload(self._direction, kind, payload)
        self._offset = end
        if end == len(self._buffer):
            self._buffer.clear()
            self._offset = 0
        return kind, payload

    def finish(self):
        """Call after EOF and draining all complete frames."""
        if len(self._buffer) != self._offset:
            raise FrameError("incomplete terminal frame")
