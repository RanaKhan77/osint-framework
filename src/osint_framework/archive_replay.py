"""Dedicated local ReplayWeb.page session with an ephemeral browser and denied external network."""

import asyncio
import hashlib
import html
import json
import re
import secrets
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .archive_review import inspect_archive
from .evidence import read_limited


def replay_assets(directory):
    directory = Path(directory)
    manifest = json.loads(read_limited(directory / "manifest.json", 20_000))
    if manifest.get("version") != "2.5.3":
        raise ValueError("Install the reviewed replay version with scripts/setup_replay.py")
    assets = {}
    for name in ("ui.js", "sw.js", "LICENSE"):
        raw = read_limited(directory / name, 15_000_000)
        if hashlib.sha256(raw).hexdigest() != manifest["files"].get(name):
            raise ValueError("Replay asset digest mismatch")
        assets[name] = raw
    return assets


@contextmanager
def replay_server(file, assets, *, start_url=""):
    file = Path(file)
    inspection = inspect_archive(file)
    archive = read_limited(file, 64_000_000)
    if hashlib.sha256(archive).hexdigest() != inspection["sha256"]:
        raise ValueError("Archive changed during validation")
    if start_url and start_url not in {r["url"] for r in inspection["records"]}:
        raise ValueError("Start URL must be present in the validated archive")
    scripts = replay_assets(assets)
    token = "/" + secrets.token_urlsafe(24) + "/"
    suffix = ".wacz" if inspection["format"] == "WACZ" else ".warc.gz"
    page = ("<!doctype html><meta charset='utf-8'><title>Offline evidence replay</title>"
            "<style>html,body{margin:0;height:100%;background:#101c25;color:#eef}header{padding:10px}replay-web-page{display:block;height:94vh}</style>"
            "<header>Offline evidence replay · Missing resources stay unavailable · Close this window to end the session</header>"
            f"<script src='{token}ui.js'></script><replay-web-page replayBase='{token}replay/' source='{token}capture{suffix}' "
            f"url='{html.escape(start_url, quote=True)}' sandbox loading='eager' newWindowBase='{token}'></replay-web-page>").encode()
    payloads = {token: (page, "text/html; charset=utf-8"), token + "ui.js": (scripts["ui.js"], "text/javascript"),
                token + "replay/sw.js": (scripts["sw.js"], "text/javascript"), token + "capture" + suffix: (archive, "application/octet-stream")}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):  # noqa: N802
            self.serve_body()

        def serve_body(self, *, head=False):
            path = urlsplit(self.path).path
            if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}" or path not in payloads:
                self.send_error(404)
                return
            body, mime = payloads[path]
            status, start, end = 200, 0, len(body) - 1
            if self.headers.get("Range"):
                match = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers["Range"])
                if not match:
                    self.send_error(416)
                    return
                start, end = int(match[1]), min(int(match[2]) if match[2] else end, end)
                if start > end:
                    self.send_error(416)
                    return
                status = 206
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start + 1))
            self.send_header("Content-Security-Policy", "default-src 'self' blob: data:; connect-src 'self' blob:; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; object-src 'none'")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(body)}")
            self.end_headers()
            if not head:
                self.wfile.write(body[start:end + 1])

        def do_HEAD(self):  # noqa: N802
            self.serve_body(head=True)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}{token}", inspection
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


async def replay(file, *, assets=None, headless=False, check_text=None):
    from playwright.async_api import async_playwright
    assets = Path(assets or Path.cwd() / ".tools/replay")
    initial = inspect_archive(file)
    start = next((r["url"] for r in initial["records"] if r["url"].startswith(("https://", "http://"))), "")
    with replay_server(file, assets, start_url=start) as (url, inspection):
        async with async_playwright() as playwright:
            # Non-loopback destinations go to a dead proxy even for service-worker traffic.
            browser = await playwright.chromium.launch(headless=headless, chromium_sandbox=True, args=[
                "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=127.0.0.1", "--disable-background-networking",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"])
            context = await browser.new_context(accept_downloads=False, service_workers="allow")
            await context.route_web_socket("**/*", lambda socket: socket.close())
            blocked = []
            async def scoped(route):
                if route.request.url.startswith(url):
                    await route.continue_()
                else:
                    blocked.append(True)
                    await route.abort()
            await context.route("**/*", scoped)
            page = await context.new_page()
            context.on("page", lambda popup: asyncio.create_task(popup.close()) if popup != page else None)
            try:
                await page.goto(url, wait_until="domcontentloaded")
                if check_text is not None:
                    found = False
                    for _ in range(100):
                        for frame in page.frames:
                            try:
                                if check_text in await frame.locator("body").inner_text(timeout=500):
                                    found = True
                                    break
                            except Exception:
                                continue
                        if found:
                            break
                        await asyncio.sleep(0.2)
                    if not found:
                        raise ValueError("Replay did not render the expected captured text")
                else:
                    await page.wait_for_event("close", timeout=0)
                return {"records": len(inspection["records"]), "blocked_external_requests": len(blocked),
                        "local_replay": True, "expected_text_verified": check_text is not None}
            finally:
                await context.close()
                await browser.close()
