#!/usr/bin/env python3
"""Snapshot CPU and memory counters for known Linux YRL service processes.

Does not discover processes or read arguments, environment, mappings, or logs.
Emit one NDJSON record per role. Failure or process replacement is not zero usage.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import sys
import time

ROLES = ("gatekeeper", "executor", "broker", "audit", "firewall")
MEMORY_FIELDS = {"Rss", "Pss", "Private_Dirty", "Anonymous"}


def parse_stat(text, pid):
    # The comm field can contain spaces and closing parentheses. It is never emitted.
    head, sep, values = text.rpartition(")")
    if not sep or head.partition(" (")[0] != str(pid):
        raise ValueError("invalid stat identity")
    fields = values.split()  # index 0 is Linux field 3 (state)
    if len(fields) < 20:
        raise ValueError("incomplete stat")
    result = int(fields[19]), int(fields[11]), int(fields[12]), int(fields[17])
    if result[0] <= 0 or min(result[1:3]) < 0 or result[3] <= 0:
        raise ValueError("invalid stat counters")
    return result


def count_fds(base):
    # Count descriptor entry names only; never resolve links or open their targets.
    with os.scandir(base / "fd") as entries:
        return sum(entry.name.isascii() and entry.name.isdecimal() for entry in entries)


def parse_smaps(text):
    counters = {}
    for line in text.splitlines():
        name, sep, raw = line.partition(":")
        if sep and name in MEMORY_FIELDS:
            fields = raw.split()
            if name in counters or len(fields) != 2 or fields[1] != "kB":
                raise ValueError("invalid smaps_rollup")
            value = int(fields[0])
            if value < 0:
                raise ValueError("invalid smaps_rollup counter")
            counters[name] = value
    if counters.keys() != MEMORY_FIELDS:
        raise ValueError("incomplete smaps_rollup")
    return {f"{k.lower()}_kib": v for k, v in counters.items()}


def snapshot(proc_root, role, pid, expected_start):
    base = proc_root / str(pid)
    t0 = time.monotonic_ns()
    wall = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result = {"role": role, "pid": pid, "start_ticks": expected_start, "utc": wall,
              "cpu_ticks_per_second": os.sysconf("SC_CLK_TCK")}
    try:
        before = parse_stat((base / "stat").read_text(errors="replace"), pid)
        if before[0] != expected_start:
            raise ValueError("unexpected process identity")
        mem = parse_smaps((base / "smaps_rollup").read_text(encoding="ascii"))
        fd_count = count_fds(base)
        after = parse_stat((base / "stat").read_text(errors="replace"), pid)
        if before[0] != after[0] or any(a > b for a,b in zip(before[1:3], after[1:3])):
            raise ValueError("process changed during snapshot")
        # Thread count may legitimately change while sampling. FD count is a
        # directory observation within the time window, not an atomic census.
        result.update(status="ok", user_ticks=after[1], system_ticks=after[2],
                      threads_begin=before[3], threads_end=after[3], fd_count=fd_count, **mem)
    except FileNotFoundError:
        result.update(status="missing")
    except PermissionError:
        result.update(status="permission-denied")
    except (OSError, ValueError):
        result.update(status="unreadable-or-stale")
    result.update(monotonic_begin_ns=t0, monotonic_end_ns=time.monotonic_ns())
    return result


def process_spec(value):
    try:
        role, pid, start = value.split(":")
        pid, start = int(pid), int(start)
        if role not in ROLES or min(pid, start) <= 0:
            raise ValueError
        return role, pid, start
    except ValueError:
        raise argparse.ArgumentTypeError("expected role:PID:start_ticks") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--process", type=process_spec, action="append", required=True,
                        help="role:PID:start_ticks; repeat with the five independent service identities")
    args = parser.parse_args()
    wanted = {role for role, _, _ in args.process}
    pids = {pid for _, pid, _ in args.process}
    if wanted != set(ROLES) or len(args.process) != len(pids) or len(pids) != len(ROLES):
        parser.error("provide each of the five roles exactly once, with distinct PIDs")
    clean = True
    for role, pid, start in args.process:
        result = snapshot(Path("/proc"), role, pid, start)
        print(json.dumps(result, sort_keys=True))
        clean &= result["status"] == "ok"
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
