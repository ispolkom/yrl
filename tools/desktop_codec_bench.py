#!/usr/bin/env python3
"""Measure a local VP8 pipeline on synthetic desktop-like frames."""
import argparse
import json
import math
import os
import re
from pathlib import Path
import subprocess
import tempfile
import time

RESOLUTIONS = ((1280, 720), (1920, 1080), (2560, 1440))
RATES = (10, 15, 24, 30)
CASES = ("static", "text", "scroll", "moving")
TEXT_REGION = "crop=960:240:16:16"


def measure(command, cwd=None, trace_phase=None):
    started = time.monotonic()
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(command, cwd=cwd, stdout=output, stderr=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            output.seek(0)
            log = output.read().decode(errors="replace")
            if child.returncode:
                raise RuntimeError(log.strip())
    result = {
        "elapsed_seconds": time.monotonic() - started,
        "cpu_seconds": usage.ru_utime + usage.ru_stime,
        "peak_rss_kib": usage.ru_maxrss,
    }

    if trace_phase:
        samples = sorted(int(n) / 1000 for n in re.findall(
            rf"bench:\s+\d+ user\s+\d+ sys\s+(\d+) real {trace_phase} ", log
        ))
        if not samples:
            raise RuntimeError(f"No FFmpeg timing records for {trace_phase}")
        # FFmpeg emits separate work and drain samples. These are command-internal
        # CPU pipeline timings, not matched source-to-display timestamps.
        result.update(ffmpeg_timing_samples=len(samples),
                      ffmpeg_phase_p95_ms=samples[math.ceil(0.95 * len(samples)) - 1],
                      ffmpeg_phase_max_ms=samples[-1])
    return result


def run_case(root, case, seconds, ffmpeg, width, height, fps):
    raw = root / "reference.mkv"
    video = root / "encoded.webm"
    stats = root / "psnr.txt"
    background = f"color=c=white:size={width}x{height}:rate={fps}"
    if case == "moving":
        background = f"testsrc2=size={width}x{height}:rate={fps}"
    filters = ["drawbox=x=16:y=16:w=960:h=240:color=white:t=fill"]
    if case == "static":
        filters.extend(["drawbox=x=0:y=0:w=iw:h=14:color=0x343b47:t=fill",
                        "drawbox=x=16:y=280:w=960:h=40:color=0xcad3e1:t=fill"])
    for row, size in enumerate((10, 12, 14, 16, 20, 24)):
        y = f"{24 + row * 37}" if case != "scroll" else f"24+mod({row * 37}-t*70+360,222)"
        shade = "0xc0c0c0" if case == "static" else "black"
        filters.append(
            f"drawtext=font='DejaVu Sans Mono':x=28:y='{y}':"
            f"fontcolor={shade}:fontsize={size}:text='YANDI · Проверка кириллицы · 0123456789 · {size}px'"
        )
    base = [ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error", "-filter_threads", "1"]
    timed = [ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "info", "-benchmark_all", "-filter_threads", "1"]
    frames = fps * seconds
    measure(base + ["-f", "lavfi", "-i", background, "-vf", ",".join(filters),
                    "-frames:v", str(frames), "-c:v", "ffv1", "-threads", "2",
                    "-pix_fmt", "yuv420p", "-y", str(raw)])
    encoding = measure(timed + ["-i", str(raw), "-an", "-c:v", "libvpx", "-threads", "2",
                               "-deadline", "realtime", "-cpu-used", "5", "-lag-in-frames", "0",
                               "-g", str(fps), "-b:v", "3M", "-y", str(video)], trace_phase="encode_video")
    decoding = measure(timed + ["-threads", "2", "-i", str(video), "-an", "-f", "null", "-"],
                       trace_phase="decode_video")
    probe = subprocess.check_output(["ffprobe", "-v", "error", "-select_streams", "v:0", "-count_frames",
                                     "-show_entries", "stream=nb_read_frames", "-of", "csv=p=0", str(video)], text=True)
    decoded_frames = int(probe.strip())
    metric = f"[0:v]{TEXT_REGION}[coded];[1:v]{TEXT_REGION}[reference];[coded][reference]psnr=stats_file={stats.name}"
    measure(base + ["-filter_complex_threads", "1", "-i", str(video), "-i", str(raw),
                    "-filter_complex", metric, "-an", "-f", "null", "-"], cwd=root)
    psnr = []
    for line in stats.read_text().splitlines():
        fields = dict(piece.split(":", 1) for piece in line.split())
        psnr.append(float(fields["psnr_y"]))
    if len(psnr) != decoded_frames or not 1 <= decoded_frames <= frames:
        raise RuntimeError(f"unexpected frame accounting: {frames=} {decoded_frames=} {len(psnr)=}")
    for phase in (encoding, decoding):
        phase["processing_fps"] = decoded_frames / phase["elapsed_seconds"]
    size = video.stat().st_size
    return {
        "case": case,
        "width": width,
        "height": height,
        "fps": fps,
        "frames": frames,
        "decoded_frames": decoded_frames,
        "offline_dropped_frames": frames - decoded_frames,
        "media_seconds": seconds,
        "encoded_bytes": size,
        "mean_mbit_per_second": size * 8 / seconds / 1_000_000,
        "text_luma_min_psnr_db": min(psnr) if min(psnr) != float("inf") else None,
        "encoding": encoding,
        "decoding": decoding,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=8, choices=range(3, 31), metavar="3..30")
    parser.add_argument("--resolution", choices=[f"{w}x{h}" for w, h in RESOLUTIONS])
    parser.add_argument("--fps", type=int, choices=RATES)
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--matrix", action="store_true", help="emit one JSON object per completed case")
    args = parser.parse_args()
    args.scratch.mkdir(parents=True, exist_ok=True)
    ffmpeg = "ffmpeg"
    version = subprocess.check_output([ffmpeg, "-version"], text=True).splitlines()[0]
    scope = "offline synthetic frames; FFmpeg phase timings, no transport or Android rendering"
    width, height = map(int, (args.resolution or "1280x720").split("x"))
    sizes = RESOLUTIONS if args.matrix and not args.resolution else ((width, height),)
    rates = RATES if args.matrix and not args.fps else (args.fps or 15,)
    cases = (args.case,) if args.case else CASES if args.matrix else ("text", "moving")
    results = []
    with tempfile.TemporaryDirectory(prefix="yrl-desktop-", dir=args.scratch) as directory:
        root = Path(directory).resolve()
        for w, h in sizes:
            for fps in rates:
                for case in cases:
                    row = run_case(root, case, args.seconds, ffmpeg, w, h, fps)
                    results.append(row)
                    if args.matrix:
                        print(json.dumps({"ffmpeg": version, "scope": scope, **row}, allow_nan=False), flush=True)
    if not args.matrix:
        print(json.dumps({"ffmpeg": version, "scope": scope, "results": results}, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
