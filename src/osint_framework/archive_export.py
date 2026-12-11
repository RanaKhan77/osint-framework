"""WACZ through the upstream packager in a separate, network-disabled Python process."""

import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .archive_review import inspect_archive
from .evidence import export_warc

CHILD = r"""
import re, socket, sys
from importlib.metadata import version
idna_version = re.fullmatch(r'(\d+)\.(\d+)(?:\.\d+)?', version('idna'))
if not idna_version or tuple(map(int, idna_version.groups())) < (3, 15):
    raise RuntimeError('Update the isolated archive runtime with scripts/setup_archives.ps1')
from wacz.main import main
import zipfile
# py-wacz 0.6 uses ZipInfo.from_file; Windows can retain backslashes in its name.
# Normalize the archive member only, preserving the source filesystem path.
original_from_file = zipfile.ZipInfo.from_file.__func__
def portable_from_file(cls, filename, arcname=None, *, strict_timestamps=True):
    info = original_from_file(cls, filename, arcname, strict_timestamps=strict_timestamps)
    info.filename = info.filename.replace(chr(92), '/')
    info.orig_filename = info.filename
    return info
zipfile.ZipInfo.from_file = classmethod(portable_from_file)
def denied(*args, **kwargs):
    raise RuntimeError('Archive packaging has no network access')
socket.socket = denied
socket.create_connection = denied
socket.getaddrinfo = denied
main(['create', '--pages', sys.argv[3], '--copy-pages', '-o', sys.argv[2], sys.argv[1]])
"""


def export_wacz(report, out, state, evidence_root, *, python=None):
    out = Path(out).resolve()
    executable = Path(python or Path.cwd() / ".tools" / "wacz" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")).resolve()
    if not executable.is_file():
        raise ValueError("Install the isolated archive tool with scripts/setup_archives.ps1, or pass its Python executable")
    if out.exists():
        raise FileExistsError("Archive output already exists")
    out.parent.mkdir(parents=True, exist_ok=True)
    environment = {k: v for k, v in os.environ.items() if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    with tempfile.TemporaryDirectory(prefix="osint-wacz-", dir=out.parent) as temporary:
        directory = Path(temporary)
        warc, archive = directory / "capture.warc.gz", directory / "capture.wacz"
        export_warc(report, warc, state, evidence_root)
        pages = directory / "pages.jsonl"
        rows = [{"format": "json-pages-1.0", "id": "pages", "title": "Preserved public pages"}]
        for artifact in report.artifacts:
            if str(artifact.get("url", "")).startswith(("https://", "http://")):
                timestamp = datetime.fromisoformat(artifact["captured_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
                rows.append({"url": artifact["url"], "title": artifact["url"], "ts": timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")})
        pages.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
        try:
            process = subprocess.run([str(executable), "-I", "-c", CHILD, str(warc), str(archive), str(pages)], cwd=directory,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment,
                timeout=90, **({"creationflags": 0x08000000} if os.name == "nt" else {}))
        except subprocess.TimeoutExpired:
            raise ValueError("WACZ packaging exceeded 90 seconds") from None
        if process.returncode or not archive.is_file():
            raise ValueError("Upstream WACZ packaging failed; verify the isolated tool installation")
        inspected = inspect_archive(archive)
        os.link(archive, out)
    return {"path": str(out), "resource_hashes_verified": inspected["resource_hashes_verified"],
            "records": len(inspected["records"]), "network_requests": 0,
            "limitations": "Replay can use captured responses only; uncaptured scripts, images and network dependencies remain missing."}
