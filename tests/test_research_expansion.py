import copy

import httpx
import pytest
from test_http import FakeLimiter
from test_native import FixtureHTTP
from test_research_workspace import case_with_evidence

from osint_framework.command_planner import interpret_command
from osint_framework.core.correlator import correlate
from osint_framework.core.http import HttpClient, SourceSkipped
from osint_framework.core.schema import QueryContext
from osint_framework.graph_groups import group_graph
from osint_framework.modules.free_sources import WikipediaModule
from osint_framework.modules.public_records import (
    AWARD_FIELDS,
    CrossrefModule,
    GleifModule,
    USASpendingModule,
)
from osint_framework.review_ledger import current_entries, record_entry


def context(**changes):
    data = dict(query="Synthetic Organization", input_type="name", purpose="Synthetic organizational research", authorized=True)
    return QueryContext(**(data | changes))


def test_command_plan_requires_unambiguous_target_and_never_authorizes_collection():
    result = interpret_command('Research "Synthetic Organization" publications using 12 requests')
    assert result["intent"]["playbook"] == "organization" and result["context"]["max_requests"] == 12
    assert {"crossref", "gleif", "usaspending"} <= set(result["plan"]["selected"])
    assert result["network_requests"] == 0 and not result["collection_started"]
    result = interpret_command("Research example.org DNS and certificates using 3 pages")
    assert result["intent"]["playbook"] == "infrastructure" and result["context"]["allowed_hosts"] == []
    assert interpret_command("plan example.org | What does the site publish?")["context"]["query"] == "example.org"
    with pytest.raises(ValueError, match="one domain"):
        interpret_command("Research example.org and example.net")
    with pytest.raises(ValueError, match="1–200"):
        interpret_command("Research example.org using 999 requests")


async def test_gleif_pagination_preserves_candidate_status_and_no_addresses():
    record = {"attributes": {"lei": "5493001KJTIIGC8Y1R12", "entity": {"legalName": {"name": "Synthetic Organization"},
              "status": "ACTIVE", "jurisdiction": "US", "legalAddress": {"addressLines": ["excluded"]}}, "registration": {"status": "ISSUED"}}}
    http = FixtureHTTP({"data": [record], "links": {"next": "https://untrusted.invalid/"}}, {"data": [], "links": {}})
    result = await GleifModule().run(context(), http)
    assert len(http.calls) == 2 and all(c[0] == "https://api.gleif.org/api/v1/lei-records" for c in http.calls)
    assert result[0].confidence == "tentative" and "excluded" not in result[0].model_dump_json()
    with pytest.raises(ValueError, match="invalid LEI"):
        await GleifModule().run(context(), FixtureHTTP({"data": [{"attributes": {"lei": "../bad"}}]}))


async def test_crossref_explicit_citation_edges_are_not_affiliation_claims():
    http = FixtureHTTP({"status": "ok", "message": {"items": [{"DOI": "10.1234/synthetic", "title": ["Synthetic study"],
                       "reference": [{"DOI": "10.1234/original"}, {"DOI": "10.1234/original"}]}], "total-results": 1}})
    rows = await CrossrefModule().run(context(), http)
    assert len(rows) == 2 and len(http.calls) == 1
    assert rows[0].relation == "publication_search_lead" and rows[0].confidence == "tentative"
    assert rows[1].relation == "cites_publication" and rows[1].subject.value == "https://doi.org/10.1234/synthetic"
    assert rows[1].metadata["reference_fetched"] is False


async def test_usaspending_readonly_contract_and_malformed_responses():
    calls = []
    def response(request):
        calls.append(request)
        return httpx.Response(200, json={"results": [{"generated_internal_id": "CONT_AWARD_SYNTHETIC",
                              "Recipient Name": "Synthetic Organization", "Description": "A fixture award"}], "page_metadata": {"hasNext": False}})
    async with HttpClient(FakeLimiter(), httpx.AsyncClient(transport=httpx.MockTransport(response))) as client:
        rows = await USASpendingModule().run(context(), client)
        assert len(rows) == 1 and rows[0].confidence == "tentative" and calls[0].method == "POST"
        payload = {"filters": {"recipient_search_text": ["Synthetic"], "award_type_codes": ["A", "B", "C", "D"]}, "fields": AWARD_FIELDS, "page": 3, "limit": 20}
        with pytest.raises(SourceSkipped, match="approved"):
            await client.lookup_json("https://api.usaspending.gov/api/v2/search/spending_by_award/", source="usaspending", payload=payload, rate_limit_per_min=6)
    assert len(calls) == 1


async def test_multilingual_search_is_bounded_and_reports_language():
    item = {"query": {"search": [{"pageid": 42, "title": "Synthetic article"}]}}
    http = FixtureHTTP(item, item)
    rows = await WikipediaModule().run(context(search_languages=["en", "hi", "hi"]), http)
    assert len(rows) == 2 and rows[1].evidence_url == "https://hi.wikipedia.org/?curid=42"
    assert rows[1].metadata["language"] == "hi" and not rows[1].metadata["translation_performed"]
    with pytest.raises(ValueError):
        context(search_languages=["evil.example"])


def test_grouping_preserves_original_edges_and_reversal_restores_nodes(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    graph = correlate(findings)
    original = copy.deepcopy(graph)
    entry = record_entry(tmp_path, case, {"kind": "merge", "text": "Synthetic display grouping only", "evidence_ids": [f.id for f in findings],
                        "entity_ids": [findings[0].subject.id, findings[0].object.id]})
    grouped = group_graph(graph, current_entries(tmp_path, case))
    assert graph == original and len(grouped["nodes"]) == 1
    assert grouped["edges"][0]["evidence_ids"] == graph["edges"][0]["evidence_ids"]
    assert grouped["edges"][0]["original_source"] == graph["edges"][0]["source"]
    record_entry(tmp_path, case, {"kind": "merge", "text": "Reverse the test grouping", "evidence_ids": entry["evidence_ids"],
                                 "entity_ids": entry["entity_ids"], "supersedes": entry["id"], "active": False})
    assert group_graph(graph, current_entries(tmp_path, case))["nodes"] == graph["nodes"]
