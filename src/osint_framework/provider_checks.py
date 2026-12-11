"""Explicit live contract checks against public reference identifiers."""

from .catalog import modules
from .core.audit import AuditLog
from .core.engine import Engine
from .core.schema import QueryContext
from .modules.extraction_pages import PAGE_SOURCES

REFERENCE_INPUTS = {"domain": "example.org", "ip": "1.1.1.1", "username": "octocat",
                    "url": "https://example.org/", "name": "Internet Archive"}


async def check_providers(state, names, *, authorized=False):
    if not authorized:
        raise ValueError("Live provider checks require explicit authorization")
    available = modules()
    if not names or len(names) > 8 or any(name not in available for name in names):
        raise ValueError("Select 1–8 known providers")
    if set(names) & (PAGE_SOURCES | {"subfinder", "gau_runner"}):
        raise ValueError("Provider checks exclude external tools and direct page collection")
    results = []
    engine = Engine(AuditLog(state))
    for name in dict.fromkeys(names):
        module = available[name]
        kind = next((kind for kind in module.spec.input_types if kind in REFERENCE_INPUTS), None)
        if kind is None:
            results.append({"source": name, "status": "not_tested", "reason": "No reference contract for this input type"})
            continue
        context = QueryContext(query=REFERENCE_INPUTS[kind], input_type=kind, purpose="Explicit public reference contract check",
                               authorized=True, max_requests=5, max_findings=10)
        report = await engine.run(context, [module])
        result = report.results[0]
        results.append({"source": name, "status": result.status, "findings": len(result.findings),
                        "elapsed_ms": result.elapsed_ms, "schema_parsed": result.status in {"ok", "empty"},
                        "meaning": "One reference lookup; no guarantee of source completeness or identity accuracy"})
    return results
