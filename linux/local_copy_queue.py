"""Bounded, explicit local copies only. Never a remote transfer queue."""
from dataclasses import dataclass, replace
from enum import Enum
import os
import re

from local_copy import (CopyCancelled, CopyCleanupError, CopyError, CopyExists, CopyNoSpace,
                        LocalCopyResult, _parts, copy_new_local)
from local_integrity import MAX_BYTES
from local_catalog import LocalFileStamp

MAX_FILES = 32
MAX_TOTAL_BYTES = 4 * MAX_BYTES


class State(Enum):
    QUEUED = "queued"
    COPY = "copy"
    VERIFY = "verify"
    SAVED = "saved"
    WARNING = "warning"
    EXISTS = "exists"
    CANCELLED = "cancelled"
    FAILED = "failed"
    NO_SPACE = "no_space"
    UNCERTAIN = "uncertain"
    SKIPPED = "skipped"


TERMINAL = frozenset((State.SAVED, State.WARNING, State.EXISTS, State.CANCELLED,
                      State.FAILED, State.NO_SPACE, State.UNCERTAIN, State.SKIPPED))


@dataclass(frozen=True)
class Item:
    source: bytes
    size: int
    modified: int | LocalFileStamp
    destination: bytes
    state: State = State.QUEUED
    done: int = 0
    sha256: str = ""


@dataclass(frozen=True)
class QueueSummary:
    total: int
    saved: int
    processed: int
    skipped: int
    cancelled: int
    conflicts: int
    failed: int
    no_space: int
    warnings: int
    uncertain: int
    unresolved: int
    saved_bytes: int
    total_bytes: int
    status: str

    @property
    def saved_fraction(self):
        # Even a failed empty file must prevent 100% success perception.
        return self.saved / self.total if self.total else 0.0


def summarize(rows, *, finished=False):
    n = len(rows)
    count = lambda state: sum(row.state is state for row in rows)
    saved, skipped, cancelled, conflicts, failed, warnings, uncertain = map(count, (
        State.SAVED, State.SKIPPED, State.CANCELLED, State.EXISTS, State.FAILED, State.WARNING, State.UNCERTAIN))
    no_space = count(State.NO_SPACE)
    failed += no_space
    processed = saved + cancelled + conflicts + failed + warnings + uncertain
    unresolved = n - processed - skipped
    if uncertain or (finished and unresolved): status = "uncertain"
    elif unresolved: status = "running" if processed or any(row.state in (State.COPY, State.VERIFY) for row in rows) else "waiting"
    elif n and saved == n: status = "success"
    elif warnings: status = "partial_warning"
    elif cancelled or skipped: status = "partial_cancelled" if saved else "cancelled"
    elif failed: status = "partial_error" if saved else "error"
    elif conflicts: status = "partial_conflict" if saved else "conflict"
    else: status = "waiting"
    return QueueSummary(n, saved, processed, skipped, cancelled, conflicts, failed, no_space, warnings, uncertain, unresolved,
        sum(row.size for row in rows if row.state is State.SAVED), sum(row.size for row in rows), status)


def plan(selections, folder):
    """Keep exact selected bytes; do not infer names from display text."""
    if not isinstance(folder, bytes):
        raise CopyError("invalid destination directory")
    if folder != b"/":
        _parts(folder)
    items = []
    used = set()
    total = 0
    for source, size, modified in selections:
        _parts(source)
        if len(items) >= MAX_FILES or not 0 <= size <= MAX_BYTES:
            raise CopyError("local queue limit")
        target = os.path.join(folder, os.path.basename(source))
        _parts(target)
        if target in used:
            raise CopyError("duplicate destination in selection")
        used.add(target)
        total += size
        if total > MAX_TOTAL_BYTES:
            raise CopyError("local queue size limit")
        items.append(Item(source, size, modified, target))
    if not items:
        raise CopyError("select regular files")
    return tuple(items)


class _Cancellation:
    def __init__(self, queue, item):
        self.queue = queue
        self.item = item

    def is_set(self):
        return self.queue.is_set() or (self.item is not None and self.item.is_set())


def run(items, cancel, notify, *, copy=copy_new_local, item_cancellations=None):
    """One operation at a time; terminal states never imply a hidden retry.

    Notify receives an immutable snapshot. The safe local-copy primitive owns
    publication, integrity verification and cleanup. An ambiguous outcome stops
    the remaining queue; an ordinary name conflict never overwrites a file.
    """
    rows = list(items)
    if (not rows or len(rows) > MAX_FILES
            or any(x.state is not State.QUEUED or not 0 <= x.size <= MAX_BYTES for x in rows)
            or sum(x.size for x in rows) > MAX_TOTAL_BYTES):
        raise CopyError("invalid local queue")
    stopped = False

    def set_row(i, **values):
        rows[i] = replace(rows[i], **values)
        notify(tuple(rows))

    for i, item in enumerate(items):
        if stopped or cancel.is_set():
            set_row(i, state=State.SKIPPED)
            continue
        item_cancel = item_cancellations[i] if item_cancellations is not None else None
        if item_cancel is not None and item_cancel.is_set():
            set_row(i, state=State.CANCELLED)
            continue
        set_row(i, state=State.COPY, done=0)

        def progress(phase, done, total):
            if phase not in ("copy", "verify") or total != item.size or not 0 <= done <= total:
                raise CopyError("invalid local progress")
            set_row(i, state=State(phase), done=done)

        try:
            result = copy(item.source, item.size, item.modified, item.destination,
                          _Cancellation(cancel, item_cancel) if item_cancel is not None else cancel, progress)
        except CopyExists:
            set_row(i, state=State.EXISTS)
        except CopyCancelled:
            set_row(i, state=State.CANCELLED)
            stopped = item_cancel is None or not item_cancel.is_set() or cancel.is_set()
        except CopyCleanupError:
            set_row(i, state=State.UNCERTAIN)
            stopped = True
        except CopyNoSpace:
            set_row(i, state=State.NO_SPACE)
        except CopyError:
            set_row(i, state=State.FAILED)
        except Exception:
            set_row(i, state=State.UNCERTAIN)
            stopped = True
        else:
            # Never present a backend contract violation as confirmed publication.
            if (not isinstance(result, LocalCopyResult) or type(result.bytes_copied) is not int
                    or result.bytes_copied != item.size or type(result.warning) is not bool
                    or not isinstance(result.sha256, str) or re.fullmatch(r"[0-9a-f]{64}", result.sha256) is None):
                set_row(i, state=State.UNCERTAIN, sha256="")
                stopped = True
                continue
            set_row(i, state=State.WARNING if result.warning else State.SAVED,
                    done=item.size, sha256=result.sha256)
            if result.warning:
                stopped = True
    return tuple(rows)
