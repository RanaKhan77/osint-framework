"""Fetch pinned upstream replay assets, verifying the npm integrity before extraction."""

import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path

import httpx

VERSION = "2.5.3"
ROOT = Path(__file__).resolve().parents[1]


def main():
    destination = ROOT / ".tools/replay"
    with httpx.Client(timeout=30, trust_env=False, follow_redirects=False) as client:
        response = client.get("https://registry.npmjs.org/replaywebpage/" + VERSION)
        response.raise_for_status()
        metadata = response.json()
        expected = metadata["dist"]["integrity"]
        url = f"https://registry.npmjs.org/replaywebpage/-/replaywebpage-{VERSION}.tgz"
        raw = bytearray()
        with client.stream("GET", url) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes():
                raw.extend(chunk)
                if len(raw) > 25_000_000:
                    raise ValueError("Replay package exceeds size limit")
    if expected != "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode():
        raise ValueError("Upstream package integrity mismatch")
    destination.mkdir(parents=True, exist_ok=True)
    hashes = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for name in ("ui.js", "sw.js", "LICENSE"):
            member = archive.getmember("package/" + name)
            if not member.isfile() or member.size > 15_000_000:
                raise ValueError("Unexpected replay asset")
            body = archive.extractfile(member).read()
            (destination / name).write_bytes(body)
            hashes[name] = hashlib.sha256(body).hexdigest()
    (destination / "manifest.json").write_text(json.dumps({"version": VERSION, "package_integrity": expected,
        "license": metadata.get("license"), "files": hashes, "source": url}, indent=2), encoding="utf-8")
    print("Installed pinned replay assets: " + str(destination))


if __name__ == "__main__":
    main()
