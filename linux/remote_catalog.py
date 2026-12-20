"""Bounded local YDL1 file-list envelope (not a network frame)."""
from dataclasses import dataclass
from enum import IntEnum
from struct import Struct
from unicodedata import category

MAX_PATH, MAX_NAME, MAX_ROWS, MAX_RESULT = 4096, 1024, 512, 256 * 1024
_HEADER, _ENTRY = Struct("<4sHH"), Struct("<BQqHH")


class CatalogError(ValueError):
    """Fixed diagnostic without remote path or filename content."""


class EntryKind(IntEnum):
    FILE, DIRECTORY, SYMLINK, OTHER = range(4)


def display_bytes(raw):
    """Render a label without losing byte distinctions or showing controls."""
    def visible(char):
        code = ord(char)
        if 0xDC80 <= code <= 0xDCFF:
            return f"\\x{code - 0xDC00:02X}"
        if char == "\\":
            return "\\\\"
        if category(char) in ("Cc", "Cf", "Zl", "Zp"):
            return f"\\u{{{code:X}}}"
        return char
    return "".join(map(visible, raw.decode("utf-8", "surrogateescape")))


@dataclass(frozen=True, slots=True)
class RemoteEntry:
    raw_name: bytes
    kind: EntryKind
    size: int
    modified: int
    mode: int

    @property
    def name(self):
        return display_bytes(self.raw_name)


@dataclass(frozen=True, slots=True)
class RemoteCatalog:
    raw_path: bytes
    entries: tuple[RemoteEntry, ...]

    @classmethod
    def decode(cls, payload):
        error = "invalid local directory snapshot"
        if not isinstance(payload, bytes) or not _HEADER.size <= len(payload) <= MAX_RESULT:
            raise CatalogError(error)
        magic, path_len, rows = _HEADER.unpack_from(payload)
        offset = _HEADER.size + path_len
        if magic != b"YDL1" or not 1 <= path_len <= MAX_PATH or rows > MAX_ROWS or offset > len(payload):
            raise CatalogError(error)
        path = payload[_HEADER.size:offset]
        if not path.startswith(b"/") or b"\0" in path:
            raise CatalogError(error)
        entries, seen = [], set()
        for _ in range(rows):
            if len(payload) - offset < _ENTRY.size:
                raise CatalogError(error)
            kind, size, modified, mode, n = _ENTRY.unpack_from(payload, offset)
            offset += _ENTRY.size
            if kind > EntryKind.OTHER or not 1 <= n <= MAX_NAME or len(payload) - offset < n:
                raise CatalogError(error)
            name = payload[offset:offset + n]
            if b"/" in name or b"\0" in name or name in (b".", b"..") or name in seen:
                raise CatalogError(error)
            offset += n
            seen.add(name)
            entries.append(RemoteEntry(name, EntryKind(kind), size, modified, mode))
        if offset != len(payload):
            raise CatalogError(error)
        return cls(path, tuple(entries))

    @property
    def path(self):
        return display_bytes(self.raw_path)

    def parent(self):
        return self.raw_path.rstrip(b"/").rpartition(b"/")[0] or b"/"

    def child(self, selected):
        if not any(row is selected for row in self.entries):
            raise CatalogError("selection is no longer available")
        path = self.raw_path + (b"" if self.raw_path.endswith(b"/") else b"/") + selected.raw_name
        if len(path) > MAX_PATH:
            raise CatalogError("selection exceeds the path limit")
        return path
