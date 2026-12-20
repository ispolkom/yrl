"""One private pipe, one helper, and only fixed events cross into GTK."""
import json
import os
from pathlib import Path
import select
import stat
import struct
import subprocess
import threading
import time

WORKER_PATH = Path("/usr/lib/yrl/desktop/yrl-desktop-worker")
TERMINAL = frozenset({
    b"invalid-settings", b"identity-unavailable", b"connection-failed", b"profile-store-unavailable",
    b"authentication-failed", b"stopped-locally", b"session-ended", b"worker-unavailable",
})


def managed_worker():
    """Only enable live controls for an installed, root-controlled executable."""
    try:
        for directory in WORKER_PATH.parents:
            info = directory.lstat()
            if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
                return None
        info = WORKER_PATH.lstat()
        if (info.st_uid == 0 and stat.S_ISREG(info.st_mode)
                and not info.st_mode & 0o6022 and info.st_mode & 0o111):
            return WORKER_PATH
    except OSError:
        pass
    return None


def wipe(buffer):
    buffer[:] = bytes(len(buffer))


def settings_frame(profile, identity, account, password_len):
    if (not os.path.isabs(identity) or not 1 <= len(account.encode()) <= 64
            or not 0 <= password_len <= 256):
        raise ValueError("Choose an absolute identity folder and check the account and password lengths.")
    config = json.dumps({
        "host": profile.host, "tcp": profile.tcp, "udp": profile.udp, "spa": profile.spa,
        "gatekeeper": profile.gatekeeper.hex(), "executor": profile.executor.hex(),
        "identity_dir": identity, "account": account,
    }, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(config) > 8192:
        raise ValueError("Connection settings are too long.")
    return struct.pack("!4sHH", b"YRLD", len(config), password_len) + config


class Worker:
    """Drives a child off the GTK thread. Finished means the child was reaped."""
    def __init__(self, path, frame, password, authenticated, finished):
        self._stop_read, self._stop_write = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._lock = threading.Lock()
        try:
            threading.Thread(target=self._run, name="yrl-session",
                             args=(path, frame, password, authenticated, finished)).start()
        except BaseException:
            self._close_stop()
            wipe(password)
            raise

    def stop(self):
        with self._lock:
            if self._stop_write is not None:
                try:
                    os.write(self._stop_write, b"X")
                except BlockingIOError:
                    pass  # Already signalled.

    def _close_stop(self):
        with self._lock:
            os.close(self._stop_read)
            os.close(self._stop_write)
            self._stop_write = None

    def _write(self, write_fd, payload, deadline):
        with memoryview(payload) as data:
            sent = 0
            while sent < len(data):
                left = max(0, deadline - time.monotonic())
                readable, writable, _ = select.select([self._stop_read], [write_fd], [], left)
                if readable:
                    return "stopped-locally"
                if not writable or time.monotonic() >= deadline:
                    return "worker-unavailable"
                try:
                    sent += os.write(write_fd, data[sent:])
                except BlockingIOError:
                    pass
        return None

    def _read_events(self, fd, deadline, authenticated):
        buffer = bytearray()
        signed_in = False
        while True:
            left = None if signed_in else max(0, deadline - time.monotonic())
            readable, _, _ = select.select([self._stop_read, fd], [], [], left)
            if self._stop_read in readable:
                return "stopped-locally"
            if fd not in readable or not signed_in and time.monotonic() >= deadline:
                return "worker-unavailable"
            chunk = os.read(fd, 64 - len(buffer))
            if not chunk:
                return "worker-unavailable"
            buffer.extend(chunk)
            while b"\n" in buffer:
                line, _, tail = buffer.partition(b"\n")
                buffer = bytearray(tail)
                if line == b"authenticated" and not signed_in:
                    signed_in = True
                    authenticated()
                elif bytes(line) in TERMINAL:
                    return line.decode("ascii")
                else:
                    return "worker-unavailable"
            if len(buffer) == 64:
                return "worker-unavailable"

    def _run(self, path, frame, password, authenticated, finished):
        proc = None
        outcome = "worker-unavailable"
        try:
            if select.select([self._stop_read], [], [], 0)[0]:
                outcome = "stopped-locally"
                return
            proc = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=0, cwd="/", env={"LANG": "C.UTF-8"})
            fd = proc.stdin.fileno()
            os.set_blocking(fd, False)
            deadline = time.monotonic() + 42
            try:
                outcome = self._write(fd, frame, deadline) or self._write(fd, password, deadline)
            finally:
                wipe(password)
            if outcome is None:
                outcome = self._read_events(proc.stdout.fileno(), deadline, authenticated)
        except (OSError, ValueError, subprocess.SubprocessError):
            outcome = "worker-unavailable"
        finally:
            wipe(password)
            try:
                if proc is not None:
                    proc.stdin.close()  # EOF requests orderly local close.
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()  # Only this helper, not a process group.
                        proc.wait()
                    proc.stdout.close()
            finally:
                self._close_stop()
                finished(outcome)
