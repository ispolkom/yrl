"""Explicit, read-only local file digest. No network, persistence or transfer."""
import hashlib
import os
import re
from enum import Enum

from local_catalog import _open_directory, matches_selection
from remote_catalog import MAX_PATH

MAX_BYTES = 512 * 1024 * 1024
CHUNK = 256 * 1024


class IntegrityError(ValueError):
    """Fixed diagnostic, without path or file data."""


class IntegrityCancelled(IntegrityError):
    pass


class DigestComparison(Enum):
    NO_REFERENCE = "no-reference"
    INVALID_REFERENCE = "invalid-reference"
    WAITING = "waiting"
    MATCH = "match"
    MISMATCH = "mismatch"


def compare_digest(actual, reference):
    """Compare two explicit SHA-256 hex strings; never read paths or files."""
    value = reference.strip(" \t\r\n")
    if not value:
        return DigestComparison.NO_REFERENCE
    if re.fullmatch(r"[0-9A-Fa-f]{64}", value) is None:
        return DigestComparison.INVALID_REFERENCE
    if re.fullmatch(r"[0-9A-Fa-f]{64}", actual) is None:
        return DigestComparison.WAITING
    return (DigestComparison.MATCH if actual.lower() == value.lower()
            else DigestComparison.MISMATCH)


def _check_cancel(cancel):
    if cancel.is_set():
        raise IntegrityCancelled("cancelled")


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def local_digest(path, expected_size, expected_mtime, cancel, progress=lambda *_: None):
    """Digest bytes read from one explicitly selected regular Linux file.

    Pin the regular inode before opening it for reading, reject links in all
    path components, bound memory and bytes, and reject detectable metadata
    changes. This is not a cryptographic proof that a concurrent writer
    could not change bytes; it is not a transfer receipt or a file lock.
    """
    if (not isinstance(path, bytes) or not path.startswith(b"/") or
            len(path) > MAX_PATH or not 0 <= expected_size <= MAX_BYTES):
        raise IntegrityError("invalid selection or size limit")
    parts = path[1:].split(b"/")
    if any(part in (b"", b".", b"..") or b"\0" in part for part in parts):
        raise IntegrityError("invalid selection")
    _check_cancel(cancel)
    parent = pinned = readable = None
    try:
        parent = _open_directory(parts[:-1])
        pinned = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        info = os.fstat(pinned)
        if not matches_selection(info, expected_size, expected_mtime):
            raise IntegrityError("selection changed or is not a regular file")
        _check_cancel(cancel)
        # Reopen the already pinned regular inode, not the original pathname.
        # Linux checks read permissions for this open; O_PATH is not a read grant.
        readable = os.open(f"/proc/self/fd/{pinned}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        initial = _identity(info)
        if _identity(os.fstat(readable)) != initial:
            raise IntegrityError("selection changed")
        digest = hashlib.sha256()
        done = 0
        progress(0, expected_size)
        while done < expected_size:
            _check_cancel(cancel)
            data = os.read(readable, min(CHUNK, expected_size - done))
            if not data:
                raise IntegrityError("file changed while reading")
            digest.update(data)
            done += len(data)
            progress(done, expected_size)
        _check_cancel(cancel)
        if (os.read(readable, 1) or _identity(os.fstat(readable)) != initial or
                _identity(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)) != initial):
            raise IntegrityError("file changed while reading")
        _check_cancel(cancel)
        return digest.hexdigest()
    except OSError:
        raise IntegrityError("local file unavailable") from None
    finally:
        for fd in (readable, pinned, parent):
            if fd is not None:
                os.close(fd)
