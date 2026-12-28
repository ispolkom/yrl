"""One optional terminal-mode worker, with no GTK calls on the I/O thread."""
import os
import queue
import select
import subprocess
import threading
import time

from desktop_worker import managed_worker, wipe
from terminal_frames import Command, Decoder, Event, FrameError, READ_SIZE, encode

HELLO = b"YRLT\0\x01\0\0"
END_STATUS = {
    1: "invalid-settings", 2: "identity-unavailable", 3: "connection-failed",
    4: "profile-store-unavailable", 5: "authentication-failed",
    6: "stopped-locally", 7: "session-ended",
}
_QUEUE_SIZE = 8


class _Stopped(Exception):
    pass


class TerminalBridge:
    """Owner polls drain() from its UI thread. Status becomes final after reap.

    Only tests supply a worker override. This does not start a local shell,
    retry with credentials after a failed hello, or emit one GUI callback per
    output chunk. Queue limits apply in both directions. Terminal text must
    be treated as data by its consumer.
    """
    _hello_bytes = HELLO
    _events_type = Event
    _reap_timeout = 3

    def _operation_deadline(self):
        return None

    def __init__(self, request, password, *, worker_detector=managed_worker):
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._incoming = queue.Queue(_QUEUE_SIZE)
        self._outgoing = queue.Queue(_QUEUE_SIZE)
        self._authenticated = False
        self._opened = False
        self._pty_done = False
        self._close_requested = False
        self._final = None
        try:
            self._read_wake, self._write_wake = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            wipe(password)
            raise
        try:
            threading.Thread(target=self._run, name="yrl-terminal",
                             args=(worker_detector, request, password)).start()
        except BaseException:
            self._close_wake()
            wipe(password)
            raise

    def _wake_locked(self):
        if self._write_wake is not None:
            try:
                os.write(self._write_wake, b"\x01")
            except BlockingIOError:
                pass

    def _close_wake(self):
        with self._lock:
            os.close(self._read_wake)
            os.close(self._write_wake)
            self._write_wake = None

    def stop(self):
        with self._lock:
            self._stop.set()
            self._wake_locked()

    def submit(self, kind, payload=b""):
        if not isinstance(kind, Command):
            return False
        frame = encode(kind, payload)
        with self._lock:
            if (self._final is not None or self._stop.is_set() or not self._authenticated
                    or self._pty_done or self._close_requested):
                return False
            if (kind == Command.OPEN) == self._opened:
                return False
            try:
                self._outgoing.put_nowait(frame)
            except queue.Full:
                return False  # The owner may show local backpressure, never buffer more.
            if kind == Command.OPEN:
                self._opened = True
            if kind == Command.CLOSE:
                self._close_requested = True
            self._wake_locked()
            return True

    def drain(self):
        """At most one queue's worth of events per UI update."""
        events = []
        for _ in range(_QUEUE_SIZE):
            try:
                events.append(self._incoming.get_nowait())
            except queue.Empty:
                break
        return events

    @property
    def finished(self):
        with self._lock:
            return self._final

    def _poll(self, read, write, deadline):
        if self._stop.is_set():
            raise _Stopped()
        left = None if deadline is None else max(0, deadline - time.monotonic())
        readable, writable, _ = select.select([self._read_wake, *read], write, [], left)
        if self._read_wake in readable:
            os.read(self._read_wake, 4096)
            readable.remove(self._read_wake)
        if self._stop.is_set():
            raise _Stopped()
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("terminal helper timed out")
        return readable, writable

    def _write(self, fd, data, deadline):
        with memoryview(data) as view:
            while view:
                _, writable = self._poll([], [fd], deadline)
                if fd in writable:
                    try:
                        count = os.write(fd, view)
                    except BlockingIOError:
                        continue
                    if not count:
                        raise OSError("terminal pipe closed")
                    view = view[count:]

    def _hello(self, output, deadline):
        reply = bytearray()
        while len(reply) < len(self._hello_bytes):
            readable, _ = self._poll([output], [], deadline)
            if output in readable:
                chunk = os.read(output, len(self._hello_bytes) - len(reply))
                if not chunk:
                    raise FrameError("terminal worker version mismatch")
                reply.extend(chunk)
                if not self._hello_bytes.startswith(reply):
                    raise FrameError("terminal worker version mismatch")

    def _event(self, kind, data):
        with self._lock:
            if kind == Event.AUTHENTICATED:
                if self._authenticated:
                    raise FrameError("duplicate terminal authentication notice")
                self._authenticated = True
            elif not self._authenticated or not self._opened or self._pty_done:
                raise FrameError("unexpected terminal worker event")
            elif kind in (Event.EXIT, Event.FAILED, Event.LOST):
                self._pty_done = True
            try:
                self._incoming.put_nowait((kind, data))
            except queue.Full:
                raise FrameError("terminal output queue full") from None

    def _events(self, proc, deadline):
        output, input_fd = proc.stdout.fileno(), proc.stdin.fileno()
        decoder = Decoder(self._events_type)
        pending = None
        write_deadline = None
        while True:
            if pending is None:
                try:
                    pending = memoryview(self._outgoing.get_nowait())
                    write_deadline = time.monotonic() + 1
                except queue.Empty:
                    pass
            deadlines = [x for x in (deadline, write_deadline, self._operation_deadline()) if x is not None]
            readable, writable = self._poll([output], [input_fd] if pending else [],
                                            min(deadlines) if deadlines else None)
            if output in readable:
                chunk = os.read(output, READ_SIZE)
                if not chunk:
                    decoder.finish()
                    return "worker-unavailable"
                decoder.push(chunk)
                while (frame := decoder.pop()) is not None:
                    kind, data = frame
                    if kind == Event.SESSION_END:
                        # SESSION_END must be the last frame in this read.
                        decoder.finish()
                        return END_STATUS[data[0]]
                    self._event(kind, data)
                    if kind == Event.AUTHENTICATED:
                        deadline = None
            if pending and input_fd in writable:
                try:
                    count = os.write(input_fd, pending)
                except BlockingIOError:
                    continue
                if not count:
                    raise OSError("terminal pipe closed")
                pending = pending[count:]
                if not pending:
                    pending = None
                    write_deadline = None

    def _run(self, detector, request, password):
        outcome = "worker-unavailable"
        proc = None
        try:
            if self._stop.is_set():
                raise _Stopped()
            path = detector()
            if path is None:
                return
            proc = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=0, cwd="/", env={"LANG": "C.UTF-8"})
            fd = proc.stdin.fileno()
            os.set_blocking(fd, False)
            deadline = time.monotonic() + 3
            self._write(fd, self._hello_bytes, deadline)
            self._hello(proc.stdout.fileno(), deadline)
            deadline = time.monotonic() + 42
            try:
                self._write(fd, request, deadline)
                self._write(fd, password, deadline)
            finally:
                wipe(password)
            outcome = self._events(proc, deadline)
        except _Stopped:
            outcome = "stopped-locally"
        except (OSError, ValueError, subprocess.SubprocessError):
            pass  # Fixed outcome; never expose raw stdout or exception text.
        finally:
            wipe(password)
            try:
                if proc is not None:
                    proc.stdin.close()  # EOF asks the worker to stop.
                    try:
                        proc.wait(timeout=self._reap_timeout)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    proc.stdout.close()
            finally:
                with self._lock:
                    self._final = "stopped-locally" if self._stop.is_set() else outcome
                    while not self._outgoing.empty():
                        self._outgoing.get_nowait()
                self._close_wake()
