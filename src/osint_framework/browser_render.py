"""Chromium rendering; scoped framework HTTP fulfills every permitted request."""

import asyncio
from pathlib import Path
from urllib.parse import urlsplit

from .core.http import USER_AGENT, SourceError, SourceSkipped
from .core.ratelimit import RateLimited
from .extraction import MAX_HTML
from .modules.webpage import _page_url

RESOURCE_TYPES = {
    "script": ("application/javascript", "text/javascript", "application/x-javascript"),
    "stylesheet": ("text/css",),
    "fetch": ("application/json", "text/plain", "text/html"),
    "xhr": ("application/json", "text/plain", "text/html"),
}
CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; frame-src 'none'; worker-src 'none'; object-src 'none'; "
       "base-uri 'none'; form-action 'none'; sandbox allow-scripts allow-same-origin")


def permitted_resource(url, origin, kind, method):
    return method == "GET" and kind in RESOURCE_TYPES and _page_url(url, origin, resource=True) is not None


async def render_page(html, url, http, robots):
    try:
        from playwright.async_api import Error, async_playwright
    except ImportError as exc:
        raise SourceSkipped('Install ".[browser]", then run python -m playwright install chromium') from exc
    origin = ("https", urlsplit(url).hostname, 443)
    blocked, failed, fetched, pending = 0, 0, 0, set()
    async with async_playwright() as driver:
        if not Path(driver.chromium.executable_path).is_file():
            raise SourceSkipped("Chromium is missing: run python -m playwright install chromium")
        browser = None
        try:
            async with asyncio.timeout(90):
                # Nothing is continued through the browser network stack. The
                # dead proxy additionally closes its fallback network path.
                browser = await driver.chromium.launch(
                    headless=True, chromium_sandbox=True, timeout=20_000,
                    proxy={"server": "http://127.0.0.1:9", "bypass": "<-loopback>"},
                    args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                          "--disable-background-networking", "--disable-quic"])
                context = await browser.new_context(service_workers="block", accept_downloads=False,
                                                     user_agent=USER_AGENT)
                page = await context.new_page()
                served_document = False

                async def handle(route):
                    nonlocal blocked, failed, fetched, served_document
                    task = asyncio.current_task()
                    pending.add(task)
                    try:
                        request = route.request
                        if (request.is_navigation_request() and request.frame == page.main_frame
                                and request.url == url and not served_document and request.method == "GET"):
                            served_document = True
                            await route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html,
                                                headers={"Content-Security-Policy": CSP})
                            return
                        kind = request.resource_type
                        if (request.is_navigation_request() or not permitted_resource(request.url, origin, kind, request.method)
                                or not robots.permits(request.url)):
                            blocked += 1
                            await route.abort()
                            return
                        try:
                            body = await http.get_text(request.url, source="webpage", pinned=True,
                                                       rate_limit_per_min=robots.rate_limit_per_min,
                                                       not_found_ok=True, allowed_content_types=RESOURCE_TYPES[kind])
                            if body is None:
                                raise SourceSkipped("Resource was not found")
                            fetched += 1
                            await route.fulfill(status=200, content_type=RESOURCE_TYPES[kind][0], body=body,
                                                headers={"Content-Security-Policy": CSP})
                        except (SourceError, SourceSkipped, RateLimited):
                            failed += 1
                            await route.abort()
                    finally:
                        pending.discard(task)

                await context.route("**/*", handle)

                async def close_socket(socket):
                    nonlocal blocked
                    blocked += 1
                    await socket.close()

                await context.route_web_socket("**/*", close_socket)
                await page.goto(url, wait_until="domcontentloaded", timeout=65_000)
                # Bounded settling, including XHR initiated by initial scripts.
                for _ in range(10):
                    await page.wait_for_timeout(100)
                    if pending:
                        await asyncio.gather(*list(pending))
                rendered = await page.content()
                if len(rendered.encode()) > MAX_HTML:
                    raise SourceError("Rendered DOM exceeds the 5 MB limit")
                return rendered, {"browser_resources_fetched": fetched, "browser_requests_blocked": blocked,
                                  "browser_resources_failed": failed,
                                  "rendering_limits": "90 seconds; initial scripts plus one-second settling; no interaction; framework CSP replaces original response headers",
                                  "rendered_dom_preserved": False}
        except TimeoutError as exc:
            raise SourceError("Browser rendering exceeded its 90-second budget") from exc
        except Error as exc:
            raise SourceError("Chromium rendering failed; check browser setup and scoped resource availability") from exc
        finally:
            if browser is not None:
                await browser.close()
