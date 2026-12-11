"""The exact bounded queries shared by preview and collection; no inferred new subjects."""

from .core.http import PartialSourceResult, SourceError, SourceSkipped
from .core.ratelimit import RateLimited


async def collect_search_queries(context, source, http, collect):
    findings = []
    for query in search_queries(context, source):
        try:
            rows = await collect(context, http, query)
        except (SourceError, SourceSkipped, RateLimited, ValueError, TimeoutError) as exc:
            if not findings:
                raise
            status = "skipped" if isinstance(exc, SourceSkipped) else "rate_limited" if isinstance(exc, RateLimited) else "error"
            # Do not reflect untrusted response bodies in diagnostics.
            message = f"Earlier query evidence retained; later query incomplete ({type(exc).__name__}). Review coverage or retry within a new budget."
            raise PartialSourceResult(findings, status, message) from exc
        findings = merge_search_findings([*findings, *rows])
        if len(findings) > context.max_findings:
            break
    return findings[:context.max_findings + 1]


def search_queries(context, source):
    if source not in {"wikipedia", "crossref"} or context.input_type not in {"name", "domain"}:
        return []
    languages = context.search_languages if source == "wikipedia" else [None]
    # Baseline first so a limited request budget cannot suppress every original query.
    return [{"source": source, "language": language,
             "query": context.query + (" " + term if term else ""),
             "term": term, "translation_performed": False}
            for term in ["", *context.search_terms] for language in languages]


def merge_search_findings(findings):
    """Keep one observation ID and all bounded query provenance that retrieved it."""
    unique = {}
    for finding in findings:
        if finding.id not in unique:
            unique[finding.id] = finding
        else:
            provenance = unique[finding.id].metadata.setdefault("matched_queries", [])
            for query in finding.metadata.get("matched_queries", []):
                if query not in provenance and len(provenance) < 16:
                    provenance.append(query)
    return list(unique.values())
