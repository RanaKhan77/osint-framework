import hashlib
import os
import subprocess
from pathlib import Path

import pytest
from test_research_workspace import context

from osint_framework.archive_export import export_wacz
from osint_framework.archive_review import inspect_archive
from osint_framework.core.schema import RunReport, utcnow
from osint_framework.evidence import export_warc
from osint_framework.media_frames import ffmpeg_executable, sample_frames, scene_frames


def capture_report(tmp_path):
    body = b"<!doctype html><title>Synthetic archive</title><p>Preserved fixture.</p>"
    source = tmp_path / "capture.bin"
    source.write_bytes(body)
    capture = {"status": 200, "headers": [["content-type", "text/html"], ["etag", '"fixture"']]}
    return RunReport(run_id="archive-fixture", context=context(), results=[], graph={}, artifacts=[{
        "url": "https://example.org/", "captured_at": utcnow().isoformat(), "path": str(source), "bytes": len(body),
        "sha256": hashlib.sha256(body).hexdigest(), "encrypted": False, "http_capture": capture}])


def test_warc_response_preserves_observed_headers_and_payload(tmp_path):
    pytest.importorskip("warcio")
    report = capture_report(tmp_path)
    output = tmp_path / "capture.warc.gz"
    export_warc(report, output, tmp_path / "state", tmp_path)
    from warcio.archiveiterator import ArchiveIterator
    with output.open("rb") as stream:
        record = next(ArchiveIterator(stream))
        assert record.rec_type == "response" and record.http_headers.get_header("content-type") == "text/html"
        assert b"Preserved fixture." in record.content_stream().read()
    report.artifacts[0]["http_capture"]["headers"].append(["set-cookie", "secret"])
    with pytest.raises(ValueError, match="headers"):
        export_warc(report, tmp_path / "bad.warc.gz", tmp_path / "state", tmp_path)


def test_actual_isolated_wacz_roundtrip(tmp_path):
    python = Path.cwd() / ".tools/wacz" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        pytest.skip("Isolated optional Webrecorder packager not installed")
    output = tmp_path / "fixture.wacz"
    result = export_wacz(capture_report(tmp_path), output, tmp_path / "state", tmp_path, python=python)
    assert result["resource_hashes_verified"] and result["records"] == 1
    assert "Preserved fixture." in inspect_archive(output)["records"][0]["text"]


def test_actual_video_sampling_and_scene_detection(tmp_path):
    executable = ffmpeg_executable()
    if not executable:
        pytest.skip("Optional FFmpeg not installed")
    video = tmp_path / "two-scenes.mp4"
    command = [executable, "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "color=c=red:s=160x120:d=1:r=10",
               "-f", "lavfi", "-i", "color=c=blue:s=160x120:d=1:r=10", "-filter_complex", "[0:v][1:v]concat=n=2:v=1:a=0[v]",
               "-map", "[v]", "-c:v", "mpeg4", str(video)]
    subprocess.run(command, check=True, timeout=20, **({"creationflags": 0x08000000} if os.name == "nt" else {}))
    samples = sample_frames(video, tmp_path / "samples", [0, 1.5])
    scenes = scene_frames(video, tmp_path / "scenes", threshold=0.1)
    assert len(samples["frames"]) == 2 and len(scenes["frames"]) == 1
    assert scenes["frames"][0]["relative_pts_seconds"] == pytest.approx(1, abs=0.15)
