"""Offline crawler captures; vendor output is always an unverified imported claim."""

import hashlib
from functools import partial
from urllib.parse import urlsplit

from ..core.schema import Entity, Finding, normalize
from .imports import ImportValidationError, _json_records, _provenance, _required

CAPTURE_TOOLS = {"scrapling", "trafilatura", "structured", "crawlee", "scrapy", "playwright",
                 "puppeteer", "selenium", "stagehand", "browser-use", "scrapegraph-ai",
                 "colly", "rod", "mechanicalsoup", "helium"}


def _rows(tool, text):
    for outer in _json_records(text):
        if tool == "firecrawl":
            if "success" in outer and outer["success"] is not True:
                raise ImportValidationError("Firecrawl export reports an unsuccessful operation")
            data = outer.get("data", outer)
            rows = data if isinstance(data, list) else [data]
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get("metadata"), dict):
                    raise ImportValidationError("Firecrawl requires page metadata with sourceURL")
                meta = row["metadata"]
                if meta.get("statusCode", 200) != 200:
                    raise ImportValidationError("Firecrawl page must report HTTP 200")
                yield {"url": _required(meta, "sourceURL"), "title": meta.get("title", ""),
                       "text": row.get("markdown", ""), "html": row.get("html", row.get("rawHtml", "")),
                       "observed_at": row.get("observed_at"), "tool": tool}
        elif tool == "crawl4ai":
            if outer.get("success") is not True:
                raise ImportValidationError("Crawl4AI requires success=true")
            if outer.get("status_code", 200) != 200:
                raise ImportValidationError("Crawl4AI page must report HTTP 200")
            markdown = outer.get("markdown", "")
            if isinstance(markdown, dict):
                markdown = markdown.get("raw_markdown", "")
            meta = outer.get("metadata") or {}
            if not isinstance(meta, dict):
                raise ImportValidationError("Crawl4AI metadata must be an object")
            yield {"url": _required(outer, "url"), "title": meta.get("title", ""), "text": markdown,
                   "html": outer.get("cleaned_html") or outer.get("html", ""),
                   "observed_at": outer.get("observed_at"), "tool": tool}
        else:
            if outer.get("schema") != "page-capture-v1" or outer.get("tool") not in CAPTURE_TOOLS:
                raise ImportValidationError("page_capture requires page-capture-v1 and a documented tool name")
            yield outer


def parse_captures(text, context, base, now, *, tool):
    if context.input_type not in {"url", "domain"}:
        raise ImportValidationError("Crawler captures require a URL or domain query")
    seen = {}
    for row in _rows(tool, text):
        url = normalize("url", _required(row, "url"))
        host = urlsplit(url).hostname
        if context.input_type == "url":
            scoped = url == context.query
        else:
            scoped = host == context.query or host.endswith("." + context.query)
        if not scoped:
            raise ImportValidationError("Captured page URL is outside the query scope")
        title, body, html = row.get("title", ""), row.get("text", ""), row.get("html", "")
        if not all(isinstance(value, str) for value in (title, body, html)):
            raise ImportValidationError("Capture title, text, and HTML must be strings")
        if len(body) > 100_000 or len(html.encode()) > 1_000_000 or len(title) > 1000:
            raise ImportValidationError("Capture exceeds per-page limits (100 KB text / 1 MB HTML / 1000-character title)")
        if not body.strip() and html.strip():
            from ..extraction import extract_page
            body = extract_page(html, url)["text"]
        if not body.strip():
            raise ImportValidationError("Capture contains no page text or HTML")
        metadata, observed = _provenance(row, base, now)
        digest = hashlib.sha256(body.encode()).hexdigest()
        if url in seen:
            if seen[url] != digest:
                raise ImportValidationError("Conflicting captures for one URL; import each observation separately")
            continue
        seen[url] = digest
        yield Finding(source="import_" + tool, subject=context.entity, relation="reported_page_capture",
                      object=Entity(kind="url", value=url), confidence="tentative", evidence_url=url,
                      legal_basis="User-supplied crawler capture; original collection permission is not independently verified.",
                      observed_at=observed, metadata={**metadata, "title": title[:300], "text": body[:24_000],
                          "text_truncated": len(body) > 24_000, "content_sha256": digest,
                          "digest_scope": "UTF-8 imported page text", "upstream_tool": row["tool"],
                          "verification": "not_independently_verified", "scripts_executed_by_importer": False,
                          "upstream_capture_completeness": "unknown; only supplied pages imported",
                          "feed_contract": "page-capture-v1" if tool == "page_capture" else tool + "-documented-json"})


PARSERS = {tool: partial(parse_captures, tool=tool) for tool in ("firecrawl", "crawl4ai", "page_capture")}
