"""Bounded public sitemap discovery through the shared scoped transport."""

import hashlib
from urllib.parse import urlsplit
from xml.etree import ElementTree

from ..core.http import SourceSkipped
from ..core.schema import Entity, Finding, ModuleSpec
from .webpage import _page_url, _parse_robots


class SitemapModule:
    spec = ModuleSpec(name="sitemap", input_types=["domain", "url"], rate_limit_per_min=6,
                      description="Public sitemap URL leads on an exact permitted host; discovered pages are not fetched",
                      terms_url="https://www.sitemaps.org/protocol.html")

    async def run(self, context, http):
        seed = _page_url(context.query if context.input_type == "url" else "https://" + context.query + "/")
        if not seed or urlsplit(seed).hostname not in context.allowed_hosts or not context.terms_url:
            raise SourceSkipped("Sitemap discovery needs an exact permitted host and permission reference")
        host = urlsplit(seed).hostname
        origin = ("https", host, 443)
        root = "https://" + host
        robots = _parse_robots(await http.get_text(root + "/robots.txt", source="webpage", rate_limit_per_min=6,
            not_found_ok=True, pinned=True, allowed_content_types=("text/plain",)))
        url = root + "/sitemap.xml"
        if not robots.permits(url):
            raise SourceSkipped("robots.txt disallows the sitemap")
        body = await http.get_text(url, source="webpage", rate_limit_per_min=robots.rate_limit_per_min,
            not_found_ok=True, pinned=True, allowed_content_types=("application/xml", "text/xml", "text/plain"))
        if body is None:
            return []
        if len(body.encode()) > 5_000_000 or "<!DOCTYPE" in body.upper() or "<!ENTITY" in body.upper():
            raise SourceSkipped("Sitemap exceeds XML limits or declares unsupported entities")
        document = ElementTree.fromstring(body)
        kind = document.tag.rsplit("}", 1)[-1]
        if kind not in {"urlset", "sitemapindex"}:
            raise ValueError("Expected a sitemap URL set or index")
        findings, seen = [], set()
        for entry in document:
            values = {child.tag.rsplit("}", 1)[-1]: child.text or "" for child in entry}
            link = _page_url(values.get("loc", "").strip(), origin)
            if not link or link in seen or not robots.permits(link):
                continue
            seen.add(link)
            findings.append(Finding(source="sitemap", subject=context.entity,
                relation="publishes_sitemap" if kind == "sitemapindex" else "lists_url",
                object=Entity(kind="url", value=link), evidence_url=url, confidence="certain",
                legal_basis="Operator-reviewed collection reference: " + context.terms_url,
                metadata={"content_sha256": hashlib.sha256(body.encode()).hexdigest(),
                          "digest_scope": "decoded sitemap text re-encoded as UTF-8",
                          "publisher_lastmod": values.get("lastmod", "")[:100],
                          "timestamp_kind": "sitemap observed; lastmod is an unverified publisher claim",
                          "current_existence_verified": False, "page_fetched": False,
                          "note": "One sitemap read; index children and listed pages are not fetched."}))
            if len(findings) > context.max_findings:
                break
        return findings
