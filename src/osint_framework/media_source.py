"""Optional Commons exact-hash provenance lookup. Never upload the input file."""

import hashlib
import re
from pathlib import Path
from urllib.parse import urlsplit

from .core.schema import utcnow
from .modules.native import _array, _object, _text

ENDPOINT = "https://commons.wikimedia.org/w/api.php"
LIMIT = 25_000_000


def media_source_plan(file):
    with Path(file).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise ValueError("Choose a nonempty media file no larger than 25 MB")
    return {"schema_version": "media-source-v1", "sha256": hashlib.sha256(raw).hexdigest(),
            "sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(), "bytes": len(raw),
            "destination": ENDPOINT, "search_started": False, "matches": [],
            "disclosure": "Search sends the SHA-1 fingerprint to Wikimedia Commons. No filename or file bytes are sent.",
            "limitations": ["Exact file hash lookup only; cropped, recompressed or edited versions may not match.",
                            "SHA-1 is a search key, not cryptographic proof of identical bytes. Returned files are not downloaded or verified.",
                            "Upload timestamps do not establish original publication, capture time, location or ownership.",
                            "An empty result says nothing about other platforms or historical file versions."]}


async def lookup_media_source(plan, http):
    if not re.fullmatch(r"[a-f0-9]{40}", plan.get("sha1", "")):
        raise ValueError("Invalid SHA-1 search key")
    response = _object(await http.get_json(ENDPOINT, source="commons_media", rate_limit_per_min=6,
        params={"action": "query", "list": "allimages", "aisha1": plan["sha1"], "ailimit": 10,
                "aiprop": "timestamp|url|sha1|size|mime|canonicaltitle", "format": "json"}))
    if "error" in response:
        raise ValueError("Commons refused the file-hash lookup")
    matches = []
    for item in _array(_object(response.get("query")).get("allimages"))[:10]:
        item = _object(item)
        if _text(item.get("sha1")).lower() != plan["sha1"]:
            raise ValueError("Commons returned a different file hash")
        url = _text(item.get("descriptionurl"), 2048)
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != "commons.wikimedia.org" or not parsed.path.startswith("/wiki/File:"):
            raise ValueError("Commons returned an unexpected evidence URL")
        matches.append({"source_url": url, "title": _text(item.get("canonicaltitle") or item.get("name"), 500),
                        "source_sha1": item["sha1"], "uploaded_at_unverified": _text(item.get("timestamp")),
                        "mime": _text(item.get("mime")), "confidence": "candidate",
                        "file_bytes_verified": False})
    return {**plan, "search_started": True, "observed_at": utcnow().isoformat(), "matches": matches,
            "truncated": bool(response.get("continue")),
            "status": "candidates_returned" if matches else "no_exact_hash_matches"}
