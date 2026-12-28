"""One private v2 desktop pipe; only a terminal result confirms publication."""
import queue
import time

from catalog_bridge import CatalogBridge
from download_frames import FILES_V3, HELLO, cancel_download, decode_download_event, start_download
from terminal_frames import CatalogEvent, FilesEvent, FrameError


class FilesBridge(CatalogBridge):
    _hello_bytes = HELLO
    _events_type = FilesEvent
    _reap_timeout = 25  # EOF requests graceful drain; forced exit never implies cleanup.

    def __init__(self, *args, **kwargs):
        self._download_deadline = None
        self._cancel_sent = False
        self._progress = None
        self._progress_new = False
        self._uploading = False
        super().__init__(*args, **kwargs)

    def _available_locked(self):
        return self._download_deadline is None and super()._available_locked()

    def download(self, remote, local):
        return self._transfer(remote, local, upload=False)

    def _transfer(self, remote, local, *, upload):
        try:
            frame = start_download(remote, local, upload=upload)
        except FrameError:
            return False
        with self._lock:
            if not self._available_locked() or (upload and not self._can_upload):
                return False
            try:
                self._outgoing.put_nowait(frame)
            except queue.Full:
                return False
            self._uploading = upload
            self._download_deadline = time.monotonic() + 325
            self._cancel_sent = False
            self._progress = None
            self._progress_new = False
            self._wake_locked()
            return True

    def cancel_download(self):
        with self._lock:
            if (self._download_deadline is None or self._cancel_sent
                    or self._final is not None or self._stop.is_set()):
                return False
            try:
                self._outgoing.put_nowait(cancel_download())
            except queue.Full:
                return False
            self._cancel_sent = True
            self._wake_locked()
            return True

    def _operation_deadline(self):
        with self._lock:
            return self._download_deadline or self._catalog_deadline

    def _event(self, kind, data):
        if kind not in (FilesEvent.DOWNLOAD_PROGRESS, FilesEvent.DOWNLOAD_RESULT):
            super()._event(CatalogEvent(kind), data)
            return
        with self._lock:
            if not self._authenticated or self._download_deadline is None:
                raise FrameError("unexpected download event")
            value = decode_download_event(kind, data, upload=self._uploading)
            if kind is FilesEvent.DOWNLOAD_PROGRESS:
                if self._progress is not None and (value[0] < self._progress[0] or value[1] != self._progress[1]):
                    raise FrameError("invalid download progression")
                self._progress = value
                self._progress_new = True
                return
            self._progress_new = False
            self._publish(kind, value)
            self._download_deadline = None
            self._cancel_sent = False

    def drain(self):
        # Coalesce progress to a single sample. Completion and progress never
        # share a batch (under one lock), so 100% cannot mask the final status.
        with self._lock:
            events = super().drain()
            if self._progress_new:
                events.append((FilesEvent.DOWNLOAD_PROGRESS, self._progress))
                self._progress_new = False
            return events


class WritableFilesBridge(FilesBridge):
    _hello_bytes = FILES_V3

    def __init__(self, *args, **kwargs):
        self._can_upload = False
        self._transport_up = True
        self._support_received = False
        super().__init__(*args, **kwargs)

    def _available_locked(self):
        return self._transport_up and super()._available_locked()

    def upload(self, remote, local):
        return self._transfer(remote, local, upload=True)

    def _event(self, kind, data):
        if kind not in (FilesEvent.UPLOAD_SUPPORT, FilesEvent.TRANSPORT_STATE):
            return super()._event(kind, data)
        with self._lock:
            if not self._authenticated or data not in (b"\x00", b"\x01"):
                raise FrameError("unexpected files status")
            enabled = data == b"\x01"
            if kind is FilesEvent.UPLOAD_SUPPORT:
                if self._support_received:
                    raise FrameError("duplicate upload capability")
                self._support_received = True
                self._can_upload = enabled
            else:
                self._transport_up = enabled
            self._publish(kind, enabled)
