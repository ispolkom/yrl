"""Private GTK/worker v2 framing; not the YRL network protocol."""
import struct
from enum import IntEnum

from terminal_frames import FrameError

HELLO = b"YRLF\0\x02\0\0"
FILES_V3 = b"YRLF\0\x03\0\0"
MAX_PATH = 4096
MAX_DOWNLOAD = 512 * 1024 * 1024
_START, _CANCEL = 6, 7
PROGRESS, RESULT = 27, 28
_HEADER = struct.Struct("!BH")
_PROGRESS = struct.Struct("!QQ")


class DownloadResult(IntEnum):
    SAVED = 1
    SAVED_SYNC_UNCONFIRMED = 2
    DESTINATION_EXISTS = 3
    CANCELLED = 4
    FAILED = 5
    LIMIT = 6


class UploadResult(IntEnum):
    SAVED = 1
    DESTINATION_EXISTS = 3
    UNCERTAIN = 7
    UNSUPPORTED = 8


def _path_ok(path, *, local):
    return (isinstance(path, bytes) and 2 <= len(path) <= MAX_PATH
            and path.startswith(b"/") and all(
                segment not in (b"", b".", b"..") and b"\0" not in segment
                and (not local or len(segment) <= 255) for segment in path[1:].split(b"/")))


def start_download(remote, local, *, upload=False):
    if not _path_ok(remote, local=False) or not _path_ok(local, local=True):
        raise FrameError("invalid download path")
    length = 2 + len(remote) + len(local)
    return _HEADER.pack(8 if upload else _START, length) + struct.pack("!H", len(remote)) + remote + local


def cancel_download():
    return _HEADER.pack(_CANCEL, 0)


def decode_download_event(kind, payload, *, upload=False):
    if kind == PROGRESS and len(payload) == _PROGRESS.size:
        done, total = _PROGRESS.unpack(payload)
        if done <= total <= MAX_DOWNLOAD:
            return done, total
    if kind == RESULT and len(payload) == 1:
        try:
            return (UploadResult if upload else DownloadResult)(payload[0])
        except ValueError:
            pass
    raise FrameError("invalid download event")
