"""Bounded WARC/WACZ validation and inert offline text review; never executes captured pages."""

import gzip
import hashlib
import html
import io
import json
import zipfile
from pathlib import Path, PurePosixPath

from .evidence import read_limited

LIMIT = 64_000_000


def _warc_records(raw):
    from warcio.archiveiterator import ArchiveIterator
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Expanded WARC exceeds 64 MB")
    rows, total = [], 0
    for index, record in enumerate(ArchiveIterator(io.BytesIO(raw))):
        if index >= 1000:
            raise ValueError("Archive exceeds 1000 records")
        if record.rec_type not in {"resource", "response"}:
            continue
        # raw_stream avoids decoding attacker-selected nested HTTP content encodings.
        payload = record.raw_stream.read(5_000_001)
        total += len(payload)
        if len(payload) > 5_000_000 or total > 20_000_000:
            raise ValueError("Archive payload exceeds its review budget")
        mime = (record.http_headers.get_header("Content-Type") if record.http_headers else record.rec_headers.get_header("Content-Type")) or ""
        encoding = record.http_headers.get_header("Content-Encoding") if record.http_headers else None
        if encoding and encoding.lower() not in {"identity", ""}:
            text, note = "", "Encoded HTTP payload retained by archive; text decoding skipped"
        elif mime.startswith(("text/", "application/json", "application/xml")) or mime == "application/octet-stream":
            from .phone import public_text
            text = payload.decode("utf-8", errors="replace")
            if "html" in mime or "<html" in text[:500].lower():
                text, _ = public_text(text)
            text, note = text[:100_000], "Inert text preview; capture completeness and source truth unverified"
        else:
            text, note = "", "Binary record; text preview unavailable"
        rows.append({"url": record.rec_headers.get_header("WARC-Target-URI"), "captured_at": record.rec_headers.get_header("WARC-Date"),
                     "record_type": record.rec_type, "sha256": hashlib.sha256(payload).hexdigest(),
                     "bytes": len(payload), "text": text, "note": note})
    return rows


def _inspect_archive(file):
    file = Path(file)
    raw = read_limited(file, LIMIT)
    if file.suffix.lower() != ".wacz":
        return {"format": "WARC", "sha256": hashlib.sha256(raw).hexdigest(), "records": _warc_records(raw), "network_requests": 0}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = [entry.filename for entry in infos]
        if len(names) > 1000 or len(set(names)) != len(names) or sum(i.file_size for i in infos) > LIMIT:
            raise ValueError("WACZ exceeds limits or contains duplicate names")
        if any(PurePosixPath(n).is_absolute() or ".." in PurePosixPath(n).parts or "\\" in n or ":" in n
               or any(ord(c) < 32 for c in n) for n in [entry.orig_filename for entry in infos]):
            raise ValueError("Unsafe WACZ member path")
        if "datapackage.json" not in names:
            raise ValueError("WACZ manifest is missing")
        manifest_raw = archive.read("datapackage.json")
        if len(manifest_raw) > 1_000_000:
            raise ValueError("WACZ manifest too large")
        manifest = json.loads(manifest_raw)
        if manifest.get("profile") != "data-package" or manifest.get("wacz_version") not in {"1.1.0", "1.1.1"}:
            raise ValueError("Supported WACZ versions are 1.1.0 and 1.1.1")
        resources = manifest.get("resources", [])
        if not isinstance(resources, list) or not resources:
            raise ValueError("Missing WACZ resources")
        paths, records = set(), []
        for item in resources:
            path = item["path"]
            if path in paths or path not in names:
                raise ValueError("Missing or duplicate WACZ resource")
            paths.add(path)
            body = archive.read(path)
            if len(body) != item["bytes"] or item["hash"] != "sha256:" + hashlib.sha256(body).hexdigest():
                raise ValueError("WACZ resource failed SHA-256/size verification")
            if path.startswith("archive/") and path.endswith((".warc", ".warc.gz")):
                records.extend(_warc_records(body))
                if len(records) > 1000 or sum(r["bytes"] for r in records) > 20_000_000:
                    raise ValueError("Combined archive review budget exceeded")
        if "pages/pages.jsonl" not in paths or not any(p.startswith("indexes/") for p in paths) or not any(p.startswith("archive/") for p in paths):
            raise ValueError("WACZ needs page, index and archive resources")
        if "datapackage-digest.json" in names:
            digest = json.loads(archive.read("datapackage-digest.json"))
            if digest.get("path") != "datapackage.json" or digest.get("hash") != "sha256:" + hashlib.sha256(manifest_raw).hexdigest():
                raise ValueError("WACZ manifest digest failed")
        extra = set(names) - paths - {"datapackage.json", "datapackage-digest.json"}
        if any(not n.endswith("/") for n in extra):
            raise ValueError("WACZ contains unlisted resources")
        return {"format": "WACZ", "sha256": hashlib.sha256(raw).hexdigest(), "records": records,
                "resource_hashes_verified": True, "network_requests": 0,
                "note": "SHA-256 resource integrity only; signatures, CDX replay semantics and source authenticity are not verified."}


def inspect_archive(file):
    try:
        return _inspect_archive(file)
    except ImportError:
        raise ValueError("Archive review needs the evidence extra (warcio)") from None
    except ValueError:
        raise
    except Exception as exc:
        # Decoder/parser exceptions must not expose local content or leave an uncaught UI traceback.
        raise ValueError(f"Archive is malformed or unsupported ({type(exc).__name__}); no extraction was performed") from None


def archive_html(result):
    sections = []
    for row in result["records"]:
        sections.append("<section><h2>" + html.escape(str(row["url"])) + "</h2><p>" + html.escape(str(row["captured_at"]))
                        + " · " + html.escape(row["note"]) + "</p><pre>" + html.escape(row["text"]) + "</pre></section>")
    return ('<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>Offline archive review</title><style>body{font:16px system-ui;max-width:1000px;margin:40px auto;background:#101b24;color:#e4edf1}pre{white-space:pre-wrap;overflow-wrap:anywhere}section{border-top:1px solid #456;margin-top:2em}</style></head>'
            '<body><h1>Offline archive review</h1><p>Inert text only. No scripts, links, remote assets or provider requests.</p>'
            + ''.join(sections) + '</body></html>')
