"""One Linux GUI session attempt; call on the GTK thread only.

A worker must release its own Rust session before announcing stopped.
A declined success is not a request to keep the stale session alive.
"""
from enum import Enum, auto


class Phase(Enum):
    IDLE = auto()
    AUTHENTICATING = auto()
    CONNECTED = auto()
    STOPPING = auto()


class SessionState:
    def __init__(self):
        self._counter = 0
        self._active = None
        self._phase = Phase.IDLE

    @property
    def phase(self):
        return self._phase

    def begin(self):
        """One worker at a time, including cancellation cleanup."""
        if self._phase is not Phase.IDLE:
            return None
        self._counter += 1
        self._active = self._counter
        self._phase = Phase.AUTHENTICATING
        return self._active

    def authenticated(self, attempt):
        """Only authenticated Rust sessions may report success, never a probe.

        False tells the worker that this attempt no longer owns the UI: it
        must dispose its handle before acknowledging that it stopped.
        """
        if self._active != attempt or self._phase is not Phase.AUTHENTICATING:
            return False
        self._phase = Phase.CONNECTED
        return True

    def request_stop(self):
        """Return the one attempt that must be stopped; do not unlock early."""
        if self._phase not in (Phase.AUTHENTICATING, Phase.CONNECTED):
            return None
        self._phase = Phase.STOPPING
        return self._active

    def stopped(self, attempt):
        """Worker completed or failed, and has released local ownership."""
        if self._active is None or self._active != attempt:
            return False
        self._active = None
        self._phase = Phase.IDLE
        return True
