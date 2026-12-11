"""Rebuild a verified upstream wheel with one documented obsolete dependency constraint removed.

CDXJ source code and its Apache-2.0 license are unchanged. This is a local packaging
patch, not an upstream release. The original and resulting hashes are recorded.
"""

import base64
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
URL = "https://files.pythonhosted.org/packages/ea/57/b2489ba52732906a1ec59c0a852ce35f806a5afe2d4e5c83c3f407e44891/cdxj_indexer-1.4.6-py2.py3-none-any.whl"
SHA256 = "91ff88e0ca8f39f9e772ccfb6e3d245344b8e80db04cca5e88f184f8cbbd6604"
NAME = "cdxj_indexer-1.4.6-py2.py3-none-any.whl"


def rebuild(raw):
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Upstream archive dependency checksum mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    metadata = "cdxj_indexer-1.4.6.dist-info/METADATA"
    old, new = b"Requires-Dist: idna<3.0", b"Requires-Dist: idna>=3.15,<4"
    if files[metadata].count(old) != 1:
        raise ValueError("Unexpected upstream dependency metadata; review before changing")
    files[metadata] = files[metadata].replace(old, new)
    record = "cdxj_indexer-1.4.6.dist-info/RECORD"
    rows = io.StringIO(newline="")
    writer = csv.writer(rows)
    for name, body in sorted(files.items()):
        if name != record:
            digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=").decode()
            writer.writerow([name, "sha256=" + digest, len(body)])
    writer.writerow([record, "", ""])
    files[record] = rows.getvalue().encode()
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for name, body in sorted(files.items()):
            info = zipfile.ZipInfo(name, (2026, 9, 27, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            output.writestr(info, body)
    return result.getvalue()


def main():
    directory = ROOT / ".tools/archive-wheel"
    directory.mkdir(parents=True, exist_ok=True)
    original = directory / "upstream.whl"
    if not original.exists():
        raw = bytearray()
        with httpx.stream("GET", URL, trust_env=False, timeout=30) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes():
                raw.extend(chunk)
                if len(raw) > 2_000_000:
                    raise ValueError("Upstream wheel exceeds its download budget")
        if hashlib.sha256(raw).hexdigest() != SHA256:
            raise ValueError("Upstream checksum mismatch")
        original.write_bytes(raw)
    patched = rebuild(original.read_bytes())
    target = directory / NAME
    target.write_bytes(patched)
    (directory / "patch-manifest.json").write_text(json.dumps({
        "upstream_url": URL, "upstream_sha256": SHA256,
        "patched_sha256": hashlib.sha256(patched).hexdigest(), "code_changed": False,
        "changes": ["Requires-Dist: idna<3.0 -> idna>=3.15,<4", "Regenerated wheel RECORD"],
        "reason": "Replace obsolete temporary Requests compatibility pin; install patched IDNA. This local wheel is not an upstream release.",
        "license": "Apache-2.0 license files preserved from upstream"}, indent=2), encoding="utf-8")
    print(target)


if __name__ == "__main__":
    main()
