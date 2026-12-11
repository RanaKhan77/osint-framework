import os

import pytest

from osint_framework.browser_render import permitted_resource
from osint_framework.catalog import free_selection
from osint_framework.core.schema import QueryContext
from osint_framework.modules.extraction_pages import ExtractionPagesModule
from osint_framework.modules.webpage import _page_url
from osint_framework.research import source_plan

ORIGIN = ("https", "example.org", 443)


@pytest.mark.parametrize("url,kind,method,allowed", [
    ("https://example.org/app.js", "script", "GET", True),
    ("https://example.org/data.json", "fetch", "GET", True),
    ("https://example.org/style.css", "stylesheet", "GET", True),
    ("https://example.org/data.json?token=secret", "fetch", "GET", False),
    ("https://example.org/data.json", "fetch", "POST", False),
    ("https://example.org/account/data.json", "fetch", "GET", False),
    ("https://other.org/app.js", "script", "GET", False),
    ("http://example.org/app.js", "script", "GET", False),
    ("https://example.org/picture.png", "image", "GET", False),
    ("https://example.org/page", "document", "GET", False),
    ("https://127.0.0.1/app.js", "script", "GET", False),
])
def test_resource_policy(url, kind, method, allowed):
    assert permitted_resource(url, ORIGIN, kind, method) is allowed
    assert _page_url("https://example.org/app.js", ORIGIN) is None


def test_browser_is_explicit_opt_in():
    ctx = QueryContext(query="example.org", input_type="domain", purpose="Synthetic browser policy check",
                       authorized=True, allowed_hosts=["example.org"], terms_url="https://example.org/terms")
    assert "playwright_pages" not in free_selection(ctx)
    assert not next(row for row in source_plan(ctx) if row["source"] == "playwright_pages")["selected"]


@pytest.mark.skipif(os.environ.get("OSINT_TEST_BROWSER") != "1", reason="Set OSINT_TEST_BROWSER=1 with Chromium installed")
async def test_real_chromium_executes_js_with_only_scoped_transport_resources():
    pytest.importorskip("playwright")

    class Transport:
        def __init__(self):
            self.calls = []

        async def get_text(self, url, **options):
            assert options["pinned"] and options["source"] == "webpage"
            self.calls.append(url)
            if url.endswith("robots.txt"):
                return "User-agent: *\nDisallow: /blocked.json"
            if url.endswith("app.js"):
                return "document.querySelector('h1').textContent='Rendered by JavaScript';"
            if url.endswith("data.json"):
                return '{"email":"hello@example.org"}'
            assert url == "https://example.org/", url
            return '''<html><body><h1>Before rendering</h1><script src="/app.js"></script>
            <script>
            fetch('/data.json').then(r=>r.json()).then(data=>{
                let a=document.createElement('a'); a.href='mailto:'+data.email;
                a.textContent=data.email; document.body.appendChild(a);
            });
            fetch('/blocked.json').catch(()=>{});
            fetch('/private').catch(()=>{});
            fetch('/submit', {method:'POST', body:'must not send'}).catch(()=>{});
            fetch('https://other.org/').catch(()=>{});
            fetch('http://127.0.0.1/').catch(()=>{});
            try {new WebSocket('wss://example.org/socket');} catch(e) {}
            </script></body></html>'''

    ctx = QueryContext(query="example.org", input_type="domain", purpose="Synthetic Chromium integration check",
                       authorized=True, allowed_hosts=["example.org"], terms_url="https://example.org/terms", max_pages=1)
    transport = Transport()
    findings = await ExtractionPagesModule("playwright").run(ctx, transport)
    page = next(f for f in findings if f.relation == "page_observed")
    assert "Rendered by JavaScript" in page.metadata["text"]
    assert any(f.object.value == "hello@example.org" for f in findings)
    assert page.metadata["browser_resources_fetched"] == 2
    assert page.metadata["browser_requests_blocked"] >= 3
    assert page.metadata["rendered_dom_sha256"] != page.metadata["content_sha256"]
    assert set(transport.calls) == {"https://example.org/robots.txt", "https://example.org/",
                                    "https://example.org/app.js", "https://example.org/data.json"}
