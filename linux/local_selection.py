"""Presentation-only selection summary. No filesystem reads or transfer plan."""
from datetime import datetime, timezone
from unicodedata import normalize
from local_ui_text import english, t

from remote_catalog import EntryKind


def selection_summary(rows):
    if not rows:
        return ""
    files = sum(row.kind is EntryKind.FILE for row in rows)
    folders = sum(row.kind is EntryKind.DIRECTORY for row in rows)
    other = len(rows) - files - folders
    size = sum(row.size for row in rows if row.kind is EntryKind.FILE)
    return t(f"Выбрано: {len(rows)} · файлов: {files} · папок: {folders} · прочих: {other} · {size:,} Б (только файлы)",
             f"Selected: {len(rows)} · files: {files} · folders: {folders} · other: {other} · {size:,} B (files only)")


def search_key(text):
    """Normalize display-only text for literal case-insensitive matching."""
    return normalize("NFC", text).casefold()


def matches_display_name(name, query_key):
    # The normalized key must never be used for opening a local entry.
    return query_key in search_key(name)


def local_order(rows, field, descending=False):
    """Return original snapshot indexes, folders first, stable raw-name ties."""
    keys = {"name": lambda row: search_key(row.name),
            "size": lambda row: row.size if row.kind is EntryKind.FILE else -1,
            "modified": lambda row: row.modified}
    key = keys[field]
    indexes = sorted(range(len(rows)), key=lambda i: rows[i].raw_name)
    indexes.sort(key=lambda i: key(rows[i]), reverse=descending)
    indexes.sort(key=lambda i: rows[i].kind is not EntryKind.DIRECTORY)
    return indexes


def local_size_label(size, *, language=None):
    if size < 1024:
        return t(f"{size} Б", f"{size} B", language=language)
    units = ((1024, "КиБ", "KiB"), (1024**2, "МиБ", "MiB"),
             (1024**3, "ГиБ", "GiB"), (1024**4, "ТиБ", "TiB"),
             (1024**5, "ПиБ", "PiB"), (1024**6, "ЭиБ", "EiB"))
    power, ru, en = next(item for item in reversed(units) if size >= item[0])
    number = f"{size/power:.1f}"
    return number + " " + en if english(language) else number.replace(".", ",") + " " + ru


def local_modified_label(seconds):
    """Explicit UTC, fixed width, no assumption of a representable timestamp."""
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "—"
