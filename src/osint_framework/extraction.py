"""Local HTML parsers. None of these functions fetch URLs or execute page scripts."""

import hashlib
import json
from importlib.metadata import version

from bs4 import BeautifulSoup

from .core.http import SourceSkipped
from .core.schema import normalize

MAX_HTML = 5_000_000
MAX_TEXT = 24_000


def _bounded_html(html):
    if not isinstance(html, str) or len(html.encode("utf-8")) > MAX_HTML:
        raise ValueError("HTML must be text of at most 5 MB")


def extract_page(html, url, *, engine="structured", css=None, xpath=None, reference=None):
    """Return bounded content and publisher claims, never inferred identity facts.

    Adaptive relocation is explicit, local, and review-required. No implicit
    Scrapling database is created, avoiding cross-case plaintext selector state.
    """
    _bounded_html(html)
    url = normalize("url", url)
    if engine not in {"structured", "scrapling", "trafilatura"}:
        raise ValueError("Choose structured, scrapling, or trafilatura")
    if (css or xpath or reference is not None) and engine != "scrapling":
        raise ValueError("Selectors and reference HTML require the scrapling engine")
    if css and xpath:
        raise ValueError("Choose CSS or XPath, not both")
    if reference is not None and not (css or xpath):
        raise ValueError("Adaptive extraction requires an explicit CSS or XPath selector")
    if reference is not None:
        _bounded_html(reference)
    if css is not None or xpath is not None:
        selector = css if css is not None else xpath
        if not selector.strip() or len(selector) > 500:
            raise ValueError("Selector must contain 1–500 characters")

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True)[:300] if soup.title else ""
    links = list(dict.fromkeys(str(a["href"]).strip() for a in soup.find_all("a", href=True)))[:2000]
    metadata = {}
    for tag in soup.find_all("meta", limit=100):
        key = tag.get("property") or tag.get("name")
        if isinstance(key, str) and (key.lower().startswith("og:") or key.lower() in {"description", "author", "date", "keywords"}):
            metadata[key.lower()[:100]] = str(tag.get("content", ""))[:1000]
    structured, warnings, structured_bytes = [], [], 0
    for tag in soup.find_all("script", attrs={"type": "application/ld+json"}, limit=26):
        raw = tag.string or tag.get_text()
        size = len(raw.encode())
        if size > 32_000 or len(structured) >= 25 or structured_bytes + size > 64_000:
            warnings.append("JSON-LD omitted at the 25-block / 32 KB block / 64 KB page limit")
            continue
        try:
            from .integrations.imports import _decode
            value = _decode(raw)
            if not isinstance(value, (dict, list)):
                raise ValueError("Expected an object or array")
            structured.append(value)
            structured_bytes += size
        except (ValueError, RecursionError):
            warnings.append("Malformed JSON-LD block omitted")
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    selected, mode, package_version, markdown = [], "not_requested", None, None
    if engine == "scrapling":
        try:
            from scrapling.parser import Selector
        except ImportError as exc:
            raise SourceSkipped('Install extraction support: python -m pip install ".[extraction]"') from exc
        package_version = version("scrapling")
        page = Selector(html, url=url, adaptive=False)
        links = list(dict.fromkeys(page.css("a::attr(href)").getall()))[:2000]
        if css or xpath:
            try:
                matches = page.css(css) if css else page.xpath(xpath)
                mode = "exact" if matches else "no_match"
                if not matches and reference is not None:
                    _bounded_html(reference)
                    old = Selector(reference, url=url, adaptive=False)
                    anchors = old.css(css) if css else old.xpath(xpath)
                    if len(anchors) != 1 or not hasattr(anchors[0], "get_all_text"):
                        raise ValueError("Reference selector must match exactly one HTML element")
                    # Similarity is not a probability of correctness.
                    matches = page.relocate(anchors[0], percentage=70, selector_type=True)
                    mode = "adaptive_review_required" if matches else "no_match"
                selected = [(node.get_all_text() if hasattr(node, "get_all_text") else str(node))[:4000]
                            for node in matches[:50]]
                if len(matches) > 50:
                    warnings.append("Selector results truncated to 50 matches")
            except ValueError:
                raise
            except Exception as exc:
                raise ValueError("Invalid or unsupported CSS/XPath selector") from exc
    elif engine == "trafilatura":
        try:
            import trafilatura
        except ImportError as exc:
            raise SourceSkipped('Install extraction support: python -m pip install ".[extraction]"') from exc
        package_version = version("trafilatura")
        options = dict(url=url, include_comments=False, include_tables=True, favor_precision=True)
        text = trafilatura.extract(html, output_format="txt", **options) or ""
        markdown = trafilatura.extract(html, output_format="markdown", **options) or ""
        if not text:
            warnings.append("No main article text found; page metadata remains available")
    result = {"schema": "page-capture-v1", "url": url, "tool": engine,
              "title": title, "text": text[:MAX_TEXT], "text_truncated": len(text) > MAX_TEXT,
              "links": links, "publisher_metadata": metadata, "json_ld": structured,
              "content_sha256": hashlib.sha256(html.encode()).hexdigest(),
              "digest_scope": "UTF-8 re-encoded supplied HTML", "engine_version": package_version,
              "selection_mode": mode, "selected": selected,
              "warnings": sorted(set(warnings)), "scripts_executed": False}
    if markdown is not None:
        result.update(markdown=markdown[:MAX_TEXT], markdown_truncated=len(markdown) > MAX_TEXT)
    if reference is not None:
        result["reference_sha256"] = hashlib.sha256(reference.encode()).hexdigest()
    return result


def structured_label(value):
    """Stable, readable graph node for a quoted publisher record."""
    digest = hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    label = str(value.get("@type", "record")) if isinstance(value, dict) else "array"
    return f"JSON-LD {label[:80]} [{digest[:16]}]"
