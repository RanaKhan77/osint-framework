"""Optional parsers behind the framework's existing scoped page transport."""

import hashlib
from importlib.metadata import version
from importlib.util import find_spec
from urllib.parse import unquote, urljoin, urlsplit

from ..core.http import SourceSkipped
from ..core.schema import Entity, Finding, ModuleSpec
from ..crawl_frontier import CrawlFrontier
from ..extraction import extract_page, structured_label
from .webpage import _page_url, _parse_robots

PAGE_SOURCES = {"webpage", "phone_pages", "scrapy_pages", "scrapling_pages", "trafilatura_pages", "structured_pages", "playwright_pages", "sitemap"}


class ExtractionPagesModule:
    def __init__(self, engine):
        self.engine = engine
        descriptions = {
            "playwright": "Opt-in Chromium JavaScript rendering with scoped GET resources; browser extra and Chromium required",
            "scrapling": "Scrapling HTML selectors, published email links, and bounded same-origin crawl",
            "trafilatura": "Trafilatura main article text and Markdown with source hashes",
            "structured": "JSON-LD and Open Graph publisher claims with source provenance",
        }
        references = {"playwright": "https://github.com/microsoft/playwright-python", "scrapling": "https://github.com/D4Vinci/Scrapling",
                      "trafilatura": "https://github.com/adbar/trafilatura",
                      "structured": "https://schema.org/"}
        self.spec = ModuleSpec(name=engine + "_pages", input_types=["url", "domain"],
                               rate_limit_per_min=6, description=descriptions[engine],
                               terms_url=references[engine])

    async def run(self, context, http):
        if self.engine != "structured" and find_spec(self.engine) is None:
            raise SourceSkipped('Install ".[browser]" and Chromium' if self.engine == "playwright"
                                else 'Install extraction support: python -m pip install ".[extraction]"')
        seed = _page_url(context.query if context.input_type == "url" else "https://" + context.query + "/")
        if not seed or urlsplit(seed).hostname not in context.allowed_hosts or not context.terms_url:
            raise SourceSkipped("Page extraction requires an exact allowed HTTPS host and permission reference")
        origin = ("https", urlsplit(seed).hostname, 443)
        robots_url = f"https://{origin[1]}/robots.txt"
        robots = _parse_robots(await http.get_text(
            robots_url, source="webpage", rate_limit_per_min=6, not_found_ok=True,
            pinned=True, allowed_content_types=("text/plain",)))
        if not robots.permits(seed):
            raise SourceSkipped("robots.txt disallows the seed page")
        frontier = CrawlFrontier(self.spec.name, seed, context, http)
        findings, seen = frontier.findings, {f.id for f in frontier.findings}
        while frontier.next_url and len(findings) <= context.max_findings:
            url = frontier.next_url
            if not robots.permits(url):
                frontier.complete_page()
                continue
            html = await http.get_text(url, source="webpage", rate_limit_per_min=robots.rate_limit_per_min,
                                       not_found_ok=True, pinned=True,
                                       allowed_content_types=("text/html", "application/xhtml+xml"))
            if html is None:
                frontier.complete_page()
                continue
            rendered_info = {}
            if self.engine == "playwright":
                from ..browser_render import render_page
                rendered, rendered_info = await render_page(html, url, http, robots)
                extracted = extract_page(rendered, url)
                rendered_info.update(rendered_dom_sha256=extracted["content_sha256"],
                                     collection_mode="JavaScript-rendered DOM; scoped framework HTTP resources")
                extracted["content_sha256"] = hashlib.sha256(html.encode()).hexdigest()
                extracted["engine_version"] = version("playwright")
            else:
                extracted = extract_page(html, url, engine=self.engine)
            common = {"content_sha256": extracted["content_sha256"], "digest_scope": extracted["digest_scope"],
                      "robots_url": robots_url, "permission_reference": context.terms_url,
                      "engine_version": extracted["engine_version"], **rendered_info}

            def add(relation, obj, metadata=None):
                finding = Finding(source=self.spec.name, subject=Entity(kind="url", value=url),
                                  relation=relation, object=obj, confidence="certain", evidence_url=url,
                                  legal_basis=f"Operator-reviewed collection reference: {context.terms_url}",
                                  metadata={**common, **(metadata or {})})
                if finding.id not in seen and len(findings) <= context.max_findings:
                    findings.append(finding)
                    seen.add(finding.id)

            add("page_observed", Entity(kind="url", value=url),
                {key: extracted[key] for key in ("title", "text", "text_truncated", "publisher_metadata", "warnings")}
                | ({"markdown": extracted["markdown"], "markdown_truncated": extracted["markdown_truncated"]}
                   if "markdown" in extracted else {}))
            if self.engine in {"structured", "playwright"}:
                for record in extracted["json_ld"]:
                    add("publishes_structured_claim", Entity(kind="record", value=structured_label(record)),
                        {"publisher_claim": record, "verification": "publisher_claim_not_independently_verified"})
            for href in extracted["links"]:
                if len(findings) > context.max_findings:
                    break
                if href.lower().startswith("mailto:"):
                    address = unquote(href[7:].split("?", 1)[0])
                    if "," not in address and ";" not in address:
                        try:
                            add("publishes_email", Entity(kind="email", value=address))
                        except ValueError:
                            pass
                    continue
                link = _page_url(urljoin(url, href), origin)
                if link:
                    add("links_to", Entity(kind="url", value=link))
                    if robots.permits(link):
                        frontier.enqueue(link)
            frontier.complete_page()
        return findings[:context.max_findings + 1]


def extraction_modules():
    return [ExtractionPagesModule(engine) for engine in ("scrapling", "trafilatura", "structured", "playwright")]
