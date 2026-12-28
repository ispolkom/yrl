"""One explicitly confirmed local directory child. No session or network."""
from dataclasses import dataclass
from contextlib import ExitStack
import ctypes
import errno
import os
import secrets
import unicodedata

from local_catalog import LocalCatalogSnapshot, LocalEntry, LocalFileStamp, _open_directory, directory_identity
from remote_catalog import EntryKind, MAX_PATH

class FolderError(ValueError):
    """Fixed diagnostic. Never includes a user path."""

class FolderExists(FolderError):
    pass

@dataclass(frozen=True)
class FolderResult:
    status: str

def valid_folder_name(name):
    if (type(name) is not str or name in ('', '.', '..') or '/' in name or '\\' in name
            or not name.strip() or any(unicodedata.category(c).startswith('C') or unicodedata.category(c) in ('Zl','Zp') for c in name)):
        raise FolderError('invalid single folder name')
    try:
        raw = name.encode('utf-8', 'strict')
    except UnicodeError:
        raise FolderError('invalid single folder name') from None
    if len(raw) > 255:
        raise FolderError('folder name too long')
    return raw

def create_local_folder(snapshot, name):
    """Use only the displayed local directory's held identity; no replacement.

    An error after successful mkdir is uncertain, not a reason to delete the
    new entry or retry. Creation does not prove that the name is still visible
    at the original path after concurrent external changes.
    """
    raw = valid_folder_name(name)
    if not isinstance(snapshot, LocalCatalogSnapshot):
        raise FolderError('local directory selection required')
    parent = snapshot.raw_path
    if (not isinstance(parent, bytes) or not parent.startswith(b'/') or len(parent)+len(raw)+1 > MAX_PATH
            or (parent != b'/' and any(p in (b'', b'.', b'..') or b'\0' in p for p in parent[1:].split(b'/')))):
        raise FolderError('invalid local directory path')
    parts = parent[1:].split(b'/') if parent != b'/' else []
    fd = None
    made = False
    try:
        fd = _open_directory(parts)
        if directory_identity(os.fstat(fd)) != snapshot.directory_identity:
            raise FolderError('local directory changed')
        try:
            os.mkdir(raw, mode=0o700, dir_fd=fd)
        except FileExistsError:
            raise FolderExists('folder name already exists') from None
        made = True
        os.fsync(fd)
        check = _open_directory(parts)
        try:
            status = ('created' if directory_identity(os.fstat(check)) == snapshot.directory_identity
                      else 'unconfirmed')
        finally:
            os.close(check)
        # Close the held parent before reporting success. Linux releases the
        # descriptor even when close reports an I/O error; never retry it.
        closing_fd, fd = fd, None
        os.close(closing_fd)
        return FolderResult(status)
    except OSError:
        if made:
            return FolderResult('unconfirmed')
        raise FolderError('local folder could not be created') from None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                # A primary failure or unconfirmed creation is already known.
                # A secondary cleanup diagnostic must not replace that result.
                pass


def _checked_directory(snapshot, stack):
    if not isinstance(snapshot, LocalCatalogSnapshot):
        raise FolderError('local directory selection required')
    raw = snapshot.raw_path
    parts = raw[1:].split(b'/') if raw != b'/' else []
    if not raw.startswith(b'/') or any(part in (b'', b'.', b'..') or b'\0' in part for part in parts):
        raise FolderError('invalid directory path')
    fd = _open_directory(parts)
    stack.callback(os.close, fd)
    if directory_identity(os.fstat(fd)) != snapshot.directory_identity:
        raise FolderError('local directory changed')
    return fd, parts


def _rename_exclusive(source_fd, source, target_fd, target):
    rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    if rename is None:
        raise OSError(errno.ENOSYS, 'exclusive rename unavailable')
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(source_fd, source, target_fd, target, 1) != 0:  # RENAME_NOREPLACE
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def change_local_entry(source, entry, destination=None, name=None):
    """Rename or move on one filesystem, or delete a file or empty folder."""
    if (not isinstance(source, LocalCatalogSnapshot) or not isinstance(entry, LocalEntry)
            or entry not in source.entries or entry.kind not in (EntryKind.FILE, EntryKind.DIRECTORY)):
        raise FolderError('local file or folder selection required')
    deleting = destination is None
    new_name = (b'.yrl-delete-' + secrets.token_hex(16).encode() if deleting else
                entry.raw_name if name is None else valid_folder_name(name))
    if not deleting and (not isinstance(destination, LocalCatalogSnapshot) or
                         len(destination.raw_path) + len(new_name) + 1 > MAX_PATH):
        raise FolderError('invalid destination')
    changed = False
    try:
        with ExitStack() as stack:
            src_fd, src_parts = _checked_directory(source, stack)
            dst_fd, dst_parts = ((src_fd, src_parts) if deleting or destination is source else
                                 _checked_directory(destination, stack))
            before = os.stat(entry.raw_name, dir_fd=src_fd, follow_symlinks=False)
            if LocalFileStamp.from_stat(before) != entry.stamp:
                raise FolderError('local entry changed')
            _rename_exclusive(src_fd, entry.raw_name, dst_fd, new_name)
            changed = True
            try:
                after = os.stat(new_name, dir_fd=dst_fd, follow_symlinks=False)
                if directory_identity(after) != directory_identity(before):
                    raise OSError(errno.ESTALE, 'local entry changed')
                if deleting:
                    remove = os.rmdir if entry.kind is EntryKind.DIRECTORY else os.unlink
                    remove(new_name, dir_fd=src_fd)
            except OSError:
                try:
                    _rename_exclusive(dst_fd, new_name, src_fd, entry.raw_name)
                except OSError:
                    return FolderResult('unconfirmed')
                return FolderResult('refused')
            os.fsync(src_fd)
            if not deleting and dst_fd != src_fd:
                os.fsync(dst_fd)
            for parts, fd in ((src_parts, src_fd), (dst_parts, dst_fd)):
                current = _open_directory(parts)
                try:
                    if directory_identity(os.fstat(current)) != directory_identity(os.fstat(fd)):
                        return FolderResult('unconfirmed')
                finally:
                    os.close(current)
        return FolderResult('changed')
    except FileExistsError:
        return FolderResult('unconfirmed' if changed else 'exists')
    except OSError:
        return FolderResult('unconfirmed' if changed else 'refused')
