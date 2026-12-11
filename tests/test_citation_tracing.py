import pytest
from test_research_workspace import context

from osint_framework.analysis import search_evidence
from osint_framework.citation_tracing import trace_citations
from osint_framework.core.cases import CaseStore
from osint_framework.core.schema import Entity, Finding, ModuleResult, RunReport


def test_explicit_references_preserve_provenance_cycles_and_uncollected_status(tmp_path):
    store = CaseStore(tmp_path)
    case = store.create("Synthetic citation chain")
    a, b, c = ["https://example.org/" + name for name in ("a", "b", "c")]
    findings = [Finding(source="fixture", subject=Entity(kind="url", value=origin), relation="cites_url",
                        object=Entity(kind="url", value=target), evidence_url="https://example.org/index",
                        legal_basis="Synthetic fixture", metadata={"excerpt": "A distinctive archival phrase"})
                for origin, target in ((a, b), (b, c), (c, a))]
    findings.append(Finding(source="fixture", subject=Entity(kind="url", value=a), relation="page_observed",
        object=Entity(kind="url", value=a), evidence_url=a, legal_basis="Synthetic fixture"))
    store.add(case, RunReport(run_id="citation-chain", context=context(), graph={},
        results=[ModuleResult(module="fixture", status="ok", findings=findings)]))
    result = trace_citations(tmp_path, case)
    assert result["network_requests"] == 0 and not result["original_publication_verified"]
    assert len(result["edges"]) == 3 and all(p["stop"] == "cycle" for p in result["paths"])
    assert {row["url"] for row in result["uncollected_references"]} == {b, c}
    assert len(search_evidence(tmp_path, case, "distinctive archival")["matches"]) == 3
    limited = trace_citations(tmp_path, case, max_depth=1, max_paths=1)
    assert len(limited["paths"]) == 1 and limited["paths"][0]["stop"] == "depth_limit"
    store.review(case, findings[1].id, "rejected", "Synthetic rejection of an unsupported reference")
    result = trace_citations(tmp_path, case)
    assert len(result["edges"]) == 2
    assert not any(findings[1].id in path["citations"] for path in result["paths"])
    assert all(path["stop"] != "cycle" for path in result["paths"])
    with pytest.raises(ValueError, match="depth"):
        trace_citations(tmp_path, case, max_depth=6)
