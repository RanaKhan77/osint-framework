import hashlib
import json

import httpx
import pytest
from test_archive_media_runtime import capture_report

from osint_framework.archive_replay import replay_assets, replay_server
from osint_framework.evidence import export_warc


def test_replay_server_checks_host_ranges_routes_and_asset_integrity(tmp_path):
    pytest.importorskip("warcio")
    assets = tmp_path / "assets"
    assets.mkdir()
    files = {name: b"synthetic asset" for name in ("ui.js", "sw.js", "LICENSE")}
    for name, raw in files.items():
        (assets / name).write_bytes(raw)
    (assets / "manifest.json").write_text(json.dumps({"version": "2.5.3", "files": {
        name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}}))
    archive = tmp_path / "fixture.warc.gz"
    export_warc(capture_report(tmp_path), archive, tmp_path / "state", tmp_path)
    with replay_server(archive, assets, start_url="https://example.org/") as (url, _), httpx.Client(trust_env=False) as client:
        assert client.get(url).status_code == 200
        assert client.get(url, headers={"Host": "attacker.invalid"}).status_code == 404
        assert client.get(url + "replay/sw.js?serveIndex=1").content == files["sw.js"]
        part = client.get(url + "capture.warc.gz", headers={"Range": "bytes=0-9"})
        assert part.status_code == 206 and part.content == archive.read_bytes()[:10]
        assert client.get(url + "capture.warc.gz", headers={"Range": "bytes=999999-"}).status_code == 416
        assert client.get(url + "capture.warc.gz", headers={"Range": "bytes=0-1,4-5"}).status_code == 416
        assert client.head(url + "ui.js").content == b""
        assert client.get(url + "../manifest.json").status_code == 404
    (assets / "ui.js").write_bytes(b"changed asset")
    with pytest.raises(ValueError, match="digest"):
        replay_assets(assets)
