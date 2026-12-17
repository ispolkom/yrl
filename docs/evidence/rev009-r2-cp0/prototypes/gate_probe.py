#!/usr/bin/env python3
"""Isolated flock/pre-fence experiment. This is not a YRL service implementation."""
import argparse
import fcntl
import json
import multiprocessing as mp
import os
from pathlib import Path
import signal
import statistics
import tempfile
import time


def atomic(path, value):
    tmp = path.with_name(path.name + '.tmp-' + str(os.getpid()))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, value)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def permit(lock, stop):
    # Pre-check stops a stream of refused readers from contending with writer.
    # The check under LOCK_SH remains authoritative for the race.
    if stop.read_bytes() != b'OPEN|G|1|none\n':
        return None
    fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    fcntl.flock(fd, fcntl.LOCK_SH)
    if stop.read_bytes() != b'OPEN|G|1|none\n':
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        return None
    return fd


def worker(lock, stop, shutdown, out):
    allowed = refused = 0
    while not shutdown.is_set():
        fd = permit(lock, stop)
        if fd is None:
            refused += 1
            time.sleep(0.0002)
            continue
        allowed += 1
        time.sleep(0.001)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    out.put((allowed, refused))


def long_holder(lock, stop, ready, seconds):
    fd = permit(lock, stop)
    ready.set()
    if fd is not None:
        time.sleep(seconds)
        os.close(fd)


def run(iterations):
    results = []
    for _ in range(iterations):
        with tempfile.TemporaryDirectory(prefix='cp0-gate-') as name:
            root = Path(name); lock = root/'lock'; stop = root/'stop'
            lock.write_bytes(b'')
            atomic(stop, b'OPEN|G|1|none\n')
            shutdown = mp.Event(); out = mp.Queue()
            workers = [mp.Process(target=worker, args=(lock, stop, shutdown, out)) for _ in range(4)]
            for w in workers: w.start()
            ready = mp.Event()
            holder = mp.Process(target=long_holder, args=(lock, stop, ready, 0.25))
            holder.start(); assert ready.wait(2)
            time.sleep(0.03)
            t0 = time.perf_counter_ns()
            atomic(stop, b'CLOSED|G|1|0123456789abcdef0123456789abcdef\n')
            tstop = time.perf_counter_ns()
            fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
            fcntl.flock(fd, fcntl.LOCK_EX)
            tex = time.perf_counter_ns()
            assert stop.read_bytes() == b'CLOSED|G|1|0123456789abcdef0123456789abcdef\n'
            post_publish_probe_allowed = sum(permit(lock, stop) is not None for _ in range(1000))
            assert post_publish_probe_allowed == 0
            assert stop.read_bytes() == b'CLOSED|G|1|0123456789abcdef0123456789abcdef\n'
            post_publish_probe_allowed = sum(permit(lock, stop) is not None for _ in range(1000))
            assert post_publish_probe_allowed == 0
            fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
            holder.join(2); shutdown.set()
            for w in workers: w.join(2)
            counts = [out.get(timeout=1) for _ in workers]
            results.append({'fence_write_ms':(tstop-t0)/1e6,'exclusive_after_fence_ms':(tex-tstop)/1e6,'writer_total_ms':(tex-t0)/1e6,'allowed_before_fence':sum(x[0] for x in counts),'refused_after_fence':sum(x[1] for x in counts),'post_publish_new_admissions':post_publish_probe_allowed,'all_children_exited':all(not w.is_alive() for w in workers) and not holder.is_alive()})
    with tempfile.TemporaryDirectory(prefix='cp0-fork-') as name:
        lock = str(Path(name)/'lock'); Path(lock).write_bytes(b'')
        fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
        fcntl.flock(fd, fcntl.LOCK_SH)
        pid = os.fork()
        if pid == 0:
            time.sleep(0.25)
            os._exit(0)
        os.close(fd)
        probe = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
        inherited_blocks = False
        try: fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: inherited_blocks = True
        os.waitpid(pid, 0)
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(probe, fcntl.LOCK_UN); os.close(probe)
    with tempfile.TemporaryDirectory(prefix='cp0-kill-') as name:
        lock = str(Path(name)/'lock'); Path(lock).write_bytes(b'')
        ready = mp.Event()
        def die_holder():
            fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
            fcntl.flock(fd, fcntl.LOCK_SH)
            ready.set()
            time.sleep(10)
        proc = mp.Process(target=die_holder); proc.start(); assert ready.wait(2)
        os.kill(proc.pid, signal.SIGKILL); proc.join(2)
        fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
    print(json.dumps({'status':'PASS' if all(x['all_children_exited'] for x in results) and inherited_blocks else 'FAIL','iterations':results,'writer_total_median_ms':statistics.median(x['writer_total_ms'] for x in results),'fork_inherited_fd_blocks_writer':inherited_blocks,'killed_owner_releases_lock':True},indent=2))

if __name__ == '__main__':
    a=argparse.ArgumentParser(); a.add_argument('--iterations',type=int,default=5)
    run(a.parse_args().iterations)
