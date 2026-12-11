"""Synthetic integration checks for composite plans, query provenance and file tracing."""

import hashlib
import os

import httpx
import pytest
from test_http import FakeLimiter
from test_native import FixtureHTTP

from osint_framework.command_planner import interpret_command
from osint_framework.core.audit import AuditLog
from osint_framework.core.engine import Engine
from osint_framework.core.http import HttpClient
from osint_framework.core.schema import QueryContext
from osint_framework.media_source import lookup_media_source, media_source_plan
from osint_framework.modules.free_sources import WikipediaModule
from osint_framework.modules.public_records import CrossrefModule
from osint_framework.planning import format_research_plan, plan_research


def context(**changes):
    return QueryContext(**(dict(query="Synthetic Foundation", input_type="name", purpose="Synthetic completion tests", authorized=True) | changes))


def test_composite_request_preserves_local_and_online_questions():
    result = interpret_command('Research "Synthetic Foundation" publications and compare documents and timeline')
    plan = result["plan"]
    assert plan["intent"]["playbook"] == "documents"
    assert plan["intent"]["additional_playbooks"] == ["organization", "events"]
    assert "crossref" in plan["online_sources"]
    assert {q["playbook"] for q in plan["questions"]} == {"documents", "organization", "events"}
    assert len({q["id"] for q in plan["questions"]}) == len(plan["questions"])
    assert all(not q["sources"] for q in plan["questions"] if q["playbook"] == "documents")
    assert [p["depends_on"] for p in plan["phases"]] == [[], ["collect"], ["verify"], ["challenge"]]
    assert result["network_requests"] == 0 and not result["collection_started"]
    assert plan_research(context(), {"playbook": "documents", "additional_playbooks": ["media"]})["selected"] == []


@pytest.mark.parametrize("terms", [[""], ["bad\nterm"], ["x" * 101], ["a", "b", "c", "d"]])
def test_invalid_search_terms_rejected(terms):
    with pytest.raises(ValueError):
        context(search_terms=terms)


async def test_wikipedia_preview_execution_and_dedup_preserve_original_subject():
    ctx = context(search_languages=["en", "hi"], search_terms=["वार्षिक रिपोर्ट"])
    plan = plan_research(ctx, sources=[{"source": "wikipedia", "selected": True}])
    response = {"query": {"search": [{"pageid": 12, "title": "Synthetic Foundation"}]}}
    http = FixtureHTTP(*[response] * 4)
    rows = await WikipediaModule().run(ctx, http)
    assert [c[1]["params"]["srsearch"] for c in http.calls] == [q["query"] for q in plan["search_queries"]]
    assert len(rows) == 2 and all(len(r.metadata["matched_queries"]) == 2 for r in rows)
    assert all(r.subject == ctx.entity and r.confidence == "tentative" for r in rows)
    assert "वार्षिक रिपोर्ट" in format_research_plan(plan)


async def test_crossref_unicode_variants_dedup_citations():
    ctx = context(search_terms=["partenariat", "वार्षिक रिपोर्ट"])
    response = {"status": "ok", "message": {"items": [{"DOI": "10.1234/synthetic", "title": ["Synthetic publication"],
        "reference": [{"DOI": "10.1234/original"}]}], "total-results": 1}}
    http = FixtureHTTP(response, response, response)
    rows = await CrossrefModule().run(ctx, http)
    assert len(rows) == 2 and all(len(r.metadata["matched_queries"]) == 3 for r in rows)
    assert http.calls[-1][1]["params"]["query.bibliographic"].endswith("वार्षिक रिपोर्ट")
    assert rows[0].subject == ctx.entity


async def test_later_query_budget_stop_keeps_evidence_and_marks_incomplete(tmp_path):
    audit = AuditLog(tmp_path)
    audit.accept_policy()
    engine = Engine(audit)
    engine.limiter = FakeLimiter()
    calls = []
    def serve(request):
        calls.append(request)
        return httpx.Response(200, json={"query": {"search": [{"pageid": 12, "title": "Fixture"}]}})
    async with HttpClient(FakeLimiter(), httpx.AsyncClient(transport=httpx.MockTransport(serve)), max_requests=1) as http:
        report = await engine.run(context(max_requests=1, search_terms=["annual report"]), [WikipediaModule()], http)
    result = report.results[0]
    assert len(calls) == 1 and len(result.findings) == 1
    assert result.status == "skipped" and result.truncated and "retained" in result.message
    assert audit.verify()[0]


async def test_exact_media_hash_lookup_is_explicit_bounded_and_provenanced(tmp_path):
    file = tmp_path / "fixture.bin"
    file.write_bytes(b"synthetic-media-content")
    plan = media_source_plan(file)
    assert not plan["search_started"] and plan["sha256"] == hashlib.sha256(file.read_bytes()).hexdigest()
    http = FixtureHTTP({"query": {"allimages": [{"sha1": plan["sha1"], "descriptionurl": "https://commons.wikimedia.org/wiki/File:Synthetic.png",
        "name": "Synthetic.png", "timestamp": "2020-01-01T00:00:00Z"}]}, "continue": {"aicontinue": "unvisited"}})
    result = await lookup_media_source(plan, http)
    assert result["truncated"] and result["status"] == "candidates_returned" and len(http.calls) == 1
    assert http.calls[0][1]["params"]["aisha1"] == plan["sha1"]
    assert file.name not in str(http.calls) and "synthetic-media-content" not in str(http.calls)
    assert not result["matches"][0]["file_bytes_verified"]
    empty = await lookup_media_source(plan, FixtureHTTP({"query": {"allimages": []}}))
    assert empty["status"] == "no_exact_hash_matches" and empty["limitations"]


@pytest.mark.parametrize("item", [{"sha1": 123}, {"sha1": "0" * 40}, {"sha1": "MATCH", "descriptionurl": "https://evil.invalid/wiki/File:X"}])
async def test_media_rejects_mismatched_hash_or_untrusted_locator(tmp_path, item):
    file = tmp_path / "fixture.bin"
    file.write_bytes(b"test")
    plan = media_source_plan(file)
    if item["sha1"] == "MATCH":
        item = {**item, "sha1": plan["sha1"]}
    with pytest.raises(ValueError):
        await lookup_media_source(plan, FixtureHTTP({"query": {"allimages": [item]}}))


def test_desktop_composite_command_and_terms_roundtrip(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from osint_framework.workbench import WorkbenchWindow
    app = QApplication.instance() or QApplication([])
    window = WorkbenchWindow(tmp_path / "state", tmp_path / "out")
    window.command_input.setText('Research "Synthetic Foundation" publications and compare documents')
    window._command()
    assert window._intent().additional_playbooks == ["organization"]
    window.search_terms_input.setText("annual report; partenariat")
    assert window._preview_context().search_terms == ["annual report", "partenariat"]
    assert "crossref" in window.research_preview.toPlainText()
    assert not window.authorized_check.isChecked()
    app.processEvents()
    window.close()


async def test_personal_trial_is_offline_isolated_and_requires_new_directory(tmp_path):
    from osint_framework.assessment import review_case
    from osint_framework.core.cases import CaseStore
    from osint_framework.personal_test import create_personal_test
    root = tmp_path / "trial"
    manifest = await create_personal_test(root)
    assert len(manifest["scenarios"]) == 4 and manifest["network_requests"] == 0 and manifest["audit_valid"]
    state = root / "state"
    cases = CaseStore(state).list()
    assert len(cases) == 4
    publication = manifest["scenarios"][0]
    review = review_case(state, publication["case_id"])
    assert review["assessments"][0]["status"] == "mixed" and len(review["possible_source_overlap"]) == 1
    graph = CaseStore(state).combined(manifest["scenarios"][1]["case_id"]).graph
    assert len(graph["nodes"]) == 3 and len(graph["edges"]) == 2
    assert (root / "index.html").is_file() and "pending" in (root / "my-results.json").read_text()
    with pytest.raises(FileExistsError):
        await create_personal_test(root)


async def test_readonly_http_workload_checks_auth_and_never_follows_redirect():
    from osint_framework.acceptance import check_http_workload
    calls = []
    def response(request):
        calls.append(request)
        status = 403 if request.headers.get("origin") else 200 if request.url.path == "/health" or request.headers.get("authorization") == "Bearer synthetic" else 401
        return httpx.Response(status, json={})
    result = await check_http_workload("https://example.org", "synthetic", requests=7, pace=0, transport=httpx.MockTransport(response))
    assert result["passed"] and result["requests"] == 7 and len(calls) == 12
    assert "synthetic" not in str(result)
    redirect = httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "https://evil.invalid"}))
    assert not (await check_http_workload("https://example.org", "synthetic", transport=redirect))["passed"]
    with pytest.raises(ValueError):
        await check_http_workload("https://example.org", "synthetic", requests=1000)
