import json

import pytest
from typer.testing import CliRunner

from osint_framework.catalog import IMPORT_CONTRACTS, inventory, modules
from osint_framework.cli import app
from osint_framework.core.http import SourceSkipped
from osint_framework.core.schema import QueryContext
from osint_framework.extraction import extract_page
from osint_framework.integrations.imports import ImportValidationError, parse_import
from osint_framework.modules.extraction_pages import ExtractionPagesModule
from osint_framework.repository_coverage import repository_coverage

URL = "https://example.org/"
HTML = '''<html><head><title>Example</title><meta property="og:title" content="Publisher title">
<script type="application/ld+json">{"@type":"Organization","name":"Example"}</script>
</head><body><nav>Navigation</nav><article><h1>Example research</h1>
<p>This is a synthetic article about a public organization. It contains enough information
for a clean article extraction test and does not describe a real person.</p>
<p>Another paragraph supplies further context for the article. The source is a fictional
example and its statements are publisher claims that require independent review.</p>
<a href="mailto:hello@example.org">Contact</a><a href="/contact">Page</a>
<a href="https://other.org/">Outside</a><a href="/private">Private</a>
</article><script>window.fakeSecret = 'SHOULD_NOT_APPEAR';</script></body></html>'''


def context(**kwargs):
    return QueryContext(query="example.org", input_type="domain", purpose="Synthetic extraction validation",
                        authorized=True, **kwargs)


class Transport:
    def __init__(self, robots="User-agent: *\nDisallow: /private", body=HTML):
        self.calls, self.robots, self.body = [], robots, body

    async def get_text(self, url, **kwargs):
        assert kwargs["pinned"] and kwargs["source"] == "webpage"
        self.calls.append(url)
        return self.robots if url.endswith("robots.txt") else self.body


@pytest.mark.parametrize("engine", ["structured", "scrapling", "trafilatura"])
async def test_native_collectors_use_scope_robots_and_budget(engine):
    if engine != "structured":
        pytest.importorskip(engine)
    module = ExtractionPagesModule(engine)
    client = Transport()
    with pytest.raises(SourceSkipped, match="exact allowed"):
        await module.run(context(), client)
    assert client.calls == []
    ctx = context(allowed_hosts=["example.org"], terms_url=URL, max_pages=2)
    results = await module.run(ctx, client)
    assert client.calls == [URL + "robots.txt", URL, URL + "contact"]
    assert any(f.object.value == "hello@example.org" for f in results)
    assert all(f.evidence_url.startswith(URL) for f in results)
    page = next(f for f in results if f.relation == "page_observed")
    assert "SHOULD_NOT_APPEAR" not in page.metadata["text"]
    assert len(page.metadata["content_sha256"]) == 64
    if engine == "structured":
        claim = next(f for f in results if f.relation == "publishes_structured_claim")
        assert claim.metadata["verification"] == "publisher_claim_not_independently_verified"
    if engine == "trafilatura":
        assert "synthetic article" in page.metadata["text"] and page.metadata["markdown"]
    with pytest.raises(SourceSkipped, match="robots"):
        await module.run(ctx, Transport(robots="User-agent: *\nDisallow: /"))


async def test_native_max_findings_reports_overflow_for_engine():
    results = await ExtractionPagesModule("structured").run(
        context(allowed_hosts=["example.org"], terms_url=URL, max_findings=1), Transport())
    assert len(results) == 2


def test_scrapling_real_css_xpath_and_adaptive_relocation(tmp_path, monkeypatch):
    pytest.importorskip("scrapling")
    monkeypatch.chdir(tmp_path)
    old = '<html><body><p class="old">Contact Example</p></body></html>'
    new = old.replace('class="old"', 'class="new"')
    for options in ({"css": ".old"}, {"xpath": '//p[@class="old"]'}):
        exact = extract_page(old, URL, engine="scrapling", **options)
        assert exact["selected"] == ["Contact Example"] and exact["selection_mode"] == "exact"
        absent = extract_page(new, URL, engine="scrapling", **options)
        assert absent["selection_mode"] == "no_match"
        adaptive = extract_page(new, URL, engine="scrapling", reference=old, **options)
        assert adaptive["selected"] == ["Contact Example"]
        assert adaptive["selection_mode"] == "adaptive_review_required"
        assert len(adaptive["reference_sha256"]) == 64
    assert not list(tmp_path.iterdir()), "Parser must not create cross-case plaintext selector state"
    with pytest.raises(ValueError, match="exactly one"):
        extract_page(new, URL, engine="scrapling", css=".missing", reference=old)


def test_structured_limits_and_untrusted_json():
    malformed = '<script type="application/ld+json">{"a":1,"a":2}</script>'
    result = extract_page(HTML + malformed, URL)
    assert result["publisher_metadata"]["og:title"] == "Publisher title"
    assert len(result["json_ld"]) == 1 and result["warnings"]
    result = extract_page("<p>" + "x" * 30_000 + "</p>", URL)
    assert len(result["text"]) == 24_000 and result["text_truncated"]
    with pytest.raises(ValueError, match="5 MB"):
        extract_page("x" * 5_000_001, URL)
    with pytest.raises(ValueError, match="scrapling"):
        extract_page(HTML, URL, css="article")


def fixture(tool, url=URL):
    if tool == "firecrawl":
        return {"success": True, "data": {"metadata": {"sourceURL": url, "title": "Demo", "statusCode": 200},
                                          "markdown": "Synthetic public page"}}
    if tool == "crawl4ai":
        return {"url": url, "success": True, "markdown": {"raw_markdown": "Synthetic public page"}}
    return {"schema": "page-capture-v1", "tool": "playwright", "url": url, "text": "Synthetic public page"}


@pytest.mark.parametrize("tool", ["firecrawl", "crawl4ai", "page_capture"])
def test_crawler_import_provenance_scope_and_failures(tool, tmp_path):
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(fixture(tool)), encoding="utf-8")
    records = parse_import(tool, path, context())
    assert len(records) == 1 and records[0].confidence == "tentative"
    assert records[0].metadata["timestamp_kind"] == "imported_at"
    assert records[0].metadata["verification"] == "not_independently_verified"
    assert records[0].metadata["import_sha256"]
    for url in ("https://example.org.attacker.org/", "https://other.org/"):
        path.write_text(json.dumps(fixture(tool, url)), encoding="utf-8")
        with pytest.raises(ImportValidationError, match="outside"):
            parse_import(tool, path, context())


def test_crawler_failed_export_duplicate_and_html_fallback(tmp_path):
    path = tmp_path / "capture.json"
    for tool, value in (("crawl4ai", {"success": False}), ("firecrawl", {"success": False})):
        path.write_text(json.dumps(value))
        with pytest.raises(ImportValidationError):
            parse_import(tool, path, context())
    row = fixture("page_capture") | {"text": "", "html": "<p>Example</p><script>evil()</script>"}
    path.write_text(json.dumps([row, row]))
    result = parse_import("page_capture", path, context())
    assert len(result) == 1 and result[0].metadata["text"] == "Example"
    path.write_text(json.dumps([row, row | {"text": "different"}]))
    with pytest.raises(ImportValidationError, match="Conflicting"):
        parse_import("page_capture", path, context())


def test_cli_export_roundtrip_and_repository_coverage(tmp_path):
    file, out = tmp_path / "page.html", tmp_path / "capture.json"
    file.write_text(HTML)
    result = CliRunner().invoke(app, ["extract-page", str(file), "--url", URL, "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert parse_import("page_capture", out, context())[0].object.value == URL
    result = CliRunner().invoke(app, ["repository-coverage"])
    assert result.exit_code == 0
    rows = json.loads(result.output)
    assert len(rows) == len(repository_coverage())
    assert next(row for row in rows if row["repository"] == "firecrawl/firecrawl")["status"] == "offline import"
    for name in ("scrapling_pages", "trafilatura_pages", "structured_pages"):
        assert name in modules()
        assert next(row for row in inventory() if row["name"] == name)["scope_required"]
    assert {"firecrawl", "crawl4ai", "page_capture"} <= IMPORT_CONTRACTS.keys()
