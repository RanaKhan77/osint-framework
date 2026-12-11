"""Bounded local video frame sampling; no remote media, face identification or tracking."""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def ffmpeg_executable():
    executable = shutil.which("ffmpeg")
    if not executable:
        try:
            import imageio_ffmpeg
            executable = imageio_ffmpeg.get_ffmpeg_exe()
        except (ImportError, RuntimeError):
            return None
    return executable


def sample_frames(file, out, timestamps, *, ffmpeg=None):
    file, out = Path(file).resolve(), Path(out).resolve()
    if file.suffix.lower() not in {".mp4", ".mov", ".mkv", ".webm", ".avi"} or not file.is_file() or file.stat().st_size > 100_000_000:
        raise ValueError("Choose a local MP4/MOV/MKV/WebM/AVI file up to 100 MB")
    timestamps = list(dict.fromkeys(timestamps))
    if not 1 <= len(timestamps) <= 12 or any(isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t) or not 0 <= t <= 3600 for t in timestamps):
        raise ValueError("Choose 1–12 distinct timestamps from 0 to 3600 seconds")
    executable = ffmpeg or ffmpeg_executable()
    if not executable:
        raise ValueError("Frame sampling needs a locally installed FFmpeg executable")
    executable = str(Path(executable).resolve())
    if not Path(executable).is_file():
        raise ValueError("FFmpeg executable does not exist")
    if out.exists():
        raise ValueError("Choose a new frame-output directory")
    from .evidence import read_limited
    raw = read_limited(file, 100_000_000)
    source_hash = hashlib.sha256(raw).hexdigest()
    out.mkdir(parents=True, exist_ok=False)
    flags = {"creationflags": 0x08000000} if os.name == "nt" else {}
    environment = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    frames = []
    # Stage one bounded immutable input so frames and source digest refer to the same bytes.
    with tempfile.TemporaryDirectory(prefix="osint-video-") as temporary:
        copied = Path(temporary) / ("input" + file.suffix.lower())
        copied.write_bytes(raw)
        for index, seconds in enumerate(timestamps):
            target = out / f"frame-{index + 1:02d}.png"
            command = [executable, "-nostdin", "-loglevel", "error", "-threads", "1", "-protocol_whitelist", "file,pipe",
                       "-ss", str(seconds), "-i", str(copied), "-map", "0:v:0", "-frames:v", "1", "-an", "-sn",
                       "-vf", "scale=1280:720:force_original_aspect_ratio=decrease", "-threads", "1", "-fs", "5000000", str(target)]
            try:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        timeout=20, env=environment, **flags)
            except subprocess.TimeoutExpired:
                raise ValueError("Frame decoding exceeded 20 seconds; partial output retained for review") from None
            if result.returncode or not target.is_file() or not 0 < target.stat().st_size <= 5_000_000:
                raise ValueError("Frame unavailable at that timestamp; partial output retained for review")
            from .media import inspect_image
            frames.append({"requested_seconds": seconds, "file": target.name, "inspection": inspect_image(target)})
    manifest = {"source_sha256": source_hash, "source_bytes": len(raw), "frames": frames,
                "method": "Analyst-selected timestamp samples, not scene-change detection. Timestamps are seek targets, not authenticated capture times."}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def scene_frames(file, out, *, threshold=0.35, max_frames=12):
    """FFmpeg scene-change candidates, bounded to the first ten minutes; not authenticity decisions."""
    file, out = Path(file).resolve(), Path(out).resolve()
    if file.suffix.lower() not in {".mp4", ".mov", ".mkv", ".webm", ".avi"} or not file.is_file():
        raise ValueError("Choose a local supported video file")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or not 0.05 <= threshold <= 0.95:
        raise ValueError("Choose a scene threshold from 0.05 to 0.95")
    if type(max_frames) is not int or not 1 <= max_frames <= 12:
        raise ValueError("Choose 1–12 scene frames")
    executable = ffmpeg_executable()
    if not executable:
        raise ValueError("Install the media extra for bundled FFmpeg")
    if out.exists():
        raise ValueError("Choose a new scene-output directory")
    from .evidence import read_limited
    raw = read_limited(file, 100_000_000)
    out.mkdir(parents=True, exist_ok=False)
    env = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    with tempfile.TemporaryDirectory(prefix="osint-scenes-") as temporary, tempfile.TemporaryFile() as log:
        copied = Path(temporary) / ("input" + file.suffix.lower())
        copied.write_bytes(raw)
        command = [executable, "-nostdin", "-hide_banner", "-loglevel", "info", "-threads", "1", "-protocol_whitelist", "file,pipe",
                   "-i", str(copied), "-t", "600", "-map", "0:v:0", "-an", "-sn", "-vf",
                   f"select=gt(scene\\,{threshold}),showinfo,scale=1280:720:force_original_aspect_ratio=decrease",
                   "-fps_mode", "vfr", "-frames:v", str(max_frames), "-threads", "1", str(out / "scene-%02d.png")]
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log, timeout=60, env=env,
                                    **({"creationflags": 0x08000000} if os.name == "nt" else {}))
        except subprocess.TimeoutExpired:
            raise ValueError("Scene decoding exceeded 60 seconds; partial frames retained") from None
        log.seek(0)
        info = log.read(250_001)
        if result.returncode or len(info) > 250_000:
            raise ValueError("Scene decoding failed or exceeded its diagnostic budget")
    times = [float(v) for v in re.findall(rb"pts_time:([0-9.+eE-]+)", info)][:max_frames]
    from .media import inspect_image
    frames = [{"file": p.name, "relative_pts_seconds": times[i] if i < len(times) else None, "inspection": inspect_image(p)}
              for i, p in enumerate(sorted(out.glob("scene-*.png"))[:max_frames])]
    manifest = {"source_sha256": hashlib.sha256(raw).hexdigest(), "source_bytes": len(raw), "frames": frames,
                "threshold": threshold, "max_duration_seconds": 600, "max_frames": max_frames,
                "method": "FFmpeg scene-change candidates; relative stream timestamps are not authenticated event dates. Static clips may produce no scene changes."}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
