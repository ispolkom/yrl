"""One explicitly selected local file, to a new explicitly selected local name.

No session, network protocol, automatic operation, directory recursion, or
replacement. The staging directory is private and on the destination mount.
"""
from dataclasses import dataclass
import errno
import hashlib
import os
import secrets
import stat

from local_catalog import _open_directory, matches_selection
from local_integrity import CHUNK, MAX_BYTES, _identity
from remote_catalog import MAX_PATH


class CopyError(ValueError):
    """Fixed diagnostic without user file paths or data."""


class CopyExists(CopyError):
    pass


class CopyNoSpace(CopyError):
    """ENOSPC before publication with confirmed cleanup."""


class CopyCancelled(CopyError):
    pass


class CopyCleanupError(CopyError):
    """The final name was not published but staging cleanup was uncertain."""


@dataclass(frozen=True)
class LocalCopyResult:
    bytes_copied: int
    sha256: str
    warning: bool


def _parts(path):
    if not isinstance(path, bytes) or len(path) > MAX_PATH or not path.startswith(b"/"):
        raise CopyError("invalid local path")
    parts = path[1:].split(b"/")
    if any(part in (b"", b".", b"..") or b"\0" in part for part in parts):
        raise CopyError("invalid local path")
    return parts


def _cancelled(cancel):
    if cancel.is_set():
        raise CopyCancelled("cancelled before publication")


def _same_object(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _same_parent(parts, fd):
    check = _open_directory(parts)
    try:
        return _same_object(os.fstat(check), os.fstat(fd))
    finally:
        os.close(check)


def copy_new_local(source, expected_size, expected_mtime, destination, cancel,
                   progress=lambda *_: None):
    """Read then verify the private staging bytes and publish with no-replace link.

    Does not preserve source ownership, mode or timestamps. Destination is 0600.
    A successful link is the commit boundary; no cancellation or later cleanup
    error can be reported as 'nothing saved'. Only detectable concurrent changes
    are refused, not a proof of an immutable source snapshot.
    """
    sp, dp = _parts(source), _parts(destination)
    if not 0 <= expected_size <= MAX_BYTES:
        raise CopyError("local preview size limit")
    _cancelled(cancel)
    src_dir = dst_dir = pinned = readable = stage_dir = staged = None
    stage_name = None
    stage_identity = None
    stage_created = False
    data_created = False
    published = False
    warning = False
    error = None
    digest_value = ""
    try:
        src_dir = _open_directory(sp[:-1])
        pinned = os.open(sp[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=src_dir)
        info = os.fstat(pinned)
        if not matches_selection(info, expected_size, expected_mtime):
            raise CopyError("selection changed or is not a regular file")
        initial = _identity(info)
        readable = os.open(f"/proc/self/fd/{pinned}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        if _identity(os.fstat(readable)) != initial:
            raise CopyError("selection changed")
        dst_dir = _open_directory(dp[:-1])
        try:
            os.stat(dp[-1], dir_fd=dst_dir, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise CopyExists("destination already exists")
        _cancelled(cancel)
        stage_name = b".yrl-local-" + secrets.token_hex(16).encode("ascii")
        os.mkdir(stage_name, mode=0o700, dir_fd=dst_dir)
        stage_created = True
        stage_identity = os.stat(stage_name, dir_fd=dst_dir, follow_symlinks=False)
        stage_dir = os.open(stage_name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC, dir_fd=dst_dir)
        stage_info = os.fstat(stage_dir)
        if (not _same_object(stage_info, stage_identity) or stage_info.st_uid != os.geteuid()
                or stat.S_IMODE(stage_info.st_mode) != 0o700):
            raise CopyError("private staging directory unavailable")
        staged = os.open(b"data", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=stage_dir)
        data_created = True
        if stat.S_IMODE(os.fstat(staged).st_mode) != 0o600:
            raise CopyError("private staging file mode unavailable")
        done = 0
        digest = hashlib.sha256()
        progress("copy", 0, expected_size)
        while done < expected_size:
            _cancelled(cancel)
            data = os.read(readable, min(CHUNK, expected_size-done))
            if not data:
                raise CopyError("source changed while reading")
            digest.update(data)
            view = memoryview(data)
            while view:
                _cancelled(cancel)
                written = os.write(staged, view)
                if written <= 0:
                    raise CopyError("staging write incomplete")
                view = view[written:]
            done += len(data)
            progress("copy", done, expected_size)
        if os.read(readable, 1) or _identity(os.fstat(readable)) != initial:
            raise CopyError("source changed while reading")
        _cancelled(cancel)
        os.fsync(staged)
        os.lseek(staged, 0, os.SEEK_SET)
        checked = 0
        check_digest = hashlib.sha256()
        progress("verify", 0, expected_size)
        while checked < expected_size:
            _cancelled(cancel)
            data = os.read(staged, min(CHUNK, expected_size-checked))
            if not data:
                raise CopyError("staging verification incomplete")
            check_digest.update(data)
            checked += len(data)
            progress("verify", checked, expected_size)
        if os.read(staged, 1) or check_digest.digest() != digest.digest():
            raise CopyError("staging checksum mismatch")
        if (_identity(os.fstat(readable)) != initial or
                _identity(os.stat(sp[-1], dir_fd=src_dir, follow_symlinks=False)) != initial):
            raise CopyError("source changed before publication")
        if not _same_parent(dp[:-1], dst_dir):
            raise CopyError("destination folder changed")
        if not _same_object(os.fstat(staged), os.stat(b"data", dir_fd=stage_dir, follow_symlinks=False)):
            raise CopyError("staging identity changed")
        _cancelled(cancel)
        # One atomic no-replace publication on the same filesystem. If links
        # are not supported, refuse; never fall back to an overwriting rename.
        try:
            os.link(b"data", dp[-1], src_dir_fd=stage_dir, dst_dir_fd=dst_dir, follow_symlinks=False)
        except FileExistsError:
            raise CopyExists("destination already exists") from None
        published = True
        digest_value = digest.hexdigest()
        if not _same_parent(dp[:-1], dst_dir):
            warning = True
    except CopyError as exc:
        error = exc
    except OSError as exc:
        error = CopyNoSpace("insufficient free space") if exc.errno == errno.ENOSPC else CopyError("local copy unavailable")
    except Exception:
        error = CopyError("local copy incomplete")
    finally:
        cleanup_ok = True
        if staged is not None:
            try: os.close(staged)
            except OSError: cleanup_ok = False
        if stage_dir is not None:
            try:
                if data_created:
                    os.unlink(b"data", dir_fd=stage_dir)
            except OSError:
                cleanup_ok = False
            try: os.close(stage_dir)
            except OSError: cleanup_ok = False
        if stage_created:
            try:
                # The directory name might have moved. Never remove another
                # directory as cleanup. A cleanup error is not hidden.
                current = os.stat(stage_name, dir_fd=dst_dir, follow_symlinks=False)
                if stage_identity is None or not _same_object(current, stage_identity) or not stat.S_ISDIR(current.st_mode):
                    cleanup_ok = False
                else:
                    os.rmdir(stage_name, dir_fd=dst_dir)
            except OSError:
                cleanup_ok = False
        if published:
            try:
                os.fsync(dst_dir)
            except OSError:
                warning = True
        for fd in (readable, pinned, src_dir, dst_dir):
            if fd is not None:
                try: os.close(fd)
                except OSError: cleanup_ok = False
        if not cleanup_ok:
            if published:
                warning = True
            else:
                error = CopyCleanupError("temporary staging cleanup uncertain")
    if published:
        return LocalCopyResult(expected_size, digest_value, warning or error is not None)
    if error is not None:
        raise error
    raise CopyError("no publication")
