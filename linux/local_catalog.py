"""Read-only local directory snapshots for the desktop pane; no network I/O."""
from dataclasses import dataclass
import os
import stat

from remote_catalog import CatalogError, EntryKind, MAX_NAME, MAX_PATH, MAX_ROWS, RemoteCatalog, RemoteEntry

_FLAGS = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC


@dataclass(frozen=True, slots=True)
class LocalFileStamp:
    """Stat metadata at selection time, not a held lock or content proof."""
    identity: tuple[int, int, int, int, int, int]

    @classmethod
    def from_stat(cls, info):
        return cls((info.st_dev, info.st_ino, info.st_mode, info.st_size,
                    info.st_mtime_ns, info.st_ctime_ns))


@dataclass(frozen=True, slots=True)
class LocalEntry(RemoteEntry):
    stamp: LocalFileStamp


@dataclass(frozen=True, slots=True)
class LocalCatalogSnapshot(RemoteCatalog):
    """Local only: identity of the explicitly opened directory."""
    directory_identity: tuple[int, int]


def directory_identity(info):
    return info.st_dev, info.st_ino


def matches_selection(info, expected_size, expected_metadata):
    if not stat.S_ISREG(info.st_mode) or info.st_size != expected_size:
        return False
    if isinstance(expected_metadata, LocalFileStamp):
        return LocalFileStamp.from_stat(info) == expected_metadata
    # Retain the old low-level seconds-based argument for direct callers.
    # The GUI selects only LocalEntry rows and never uses this fallback.
    return type(expected_metadata) is int and int(info.st_mtime) == expected_metadata


def _open_directory(parts):
    # Open components relative to their already-open parents. Do not follow
    # symlinks or resolve an ancestor again after it has been opened.
    fd = os.open(b"/", _FLAGS)
    try:
        for component in parts:
            child = os.open(component, _FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_local_catalog(raw_path):
    """Call off the UI thread after the user picks a local directory.

    Fail atomically on excess rows or unreadable directories. Entries contain
    lstat metadata only; neither regular files nor link targets are opened.
    """
    if not isinstance(raw_path, bytes) or len(raw_path) > MAX_PATH or not raw_path.startswith(b"/"):
        raise CatalogError("invalid local directory path")
    components = raw_path[1:].split(b"/") if raw_path != b"/" else []
    if any(part in (b"", b".", b"..") or b"\x00" in part for part in components):
        raise CatalogError("invalid local directory path")
    rows = []
    try:
        fd = _open_directory(components)
        try:
            identity = directory_identity(os.fstat(fd))
            with os.scandir(fd) as entries:
                for entry in entries:
                    if len(rows) == MAX_ROWS:
                        raise CatalogError("local directory exceeds the preview limit")
                    name = os.fsencode(entry.name)
                    if len(name) > MAX_NAME:
                        raise CatalogError("local directory contains a name beyond the preview limit")
                    info = entry.stat(follow_symlinks=False)
                    mode = info.st_mode
                    kind = (EntryKind.DIRECTORY if stat.S_ISDIR(mode) else
                            EntryKind.FILE if stat.S_ISREG(mode) else
                            EntryKind.SYMLINK if stat.S_ISLNK(mode) else EntryKind.OTHER)
                    rows.append(LocalEntry(name, kind, info.st_size if kind is EntryKind.FILE else 0,
                                           int(info.st_mtime), stat.S_IMODE(mode), LocalFileStamp.from_stat(info)))
        finally:
            os.close(fd)
    except OSError:
        raise CatalogError("local directory not available") from None
    rows.sort(key=lambda row: (row.kind is not EntryKind.DIRECTORY, row.raw_name))
    return LocalCatalogSnapshot(raw_path, tuple(rows), identity)
