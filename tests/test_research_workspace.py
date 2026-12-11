import asyncio
import json
import threading
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from osint_framework.assessment import (
    Answer,
    answers,
    assessment_markdown,
    review_case,
    save_answer,
)
from osint_framework.cli import app
from osint_framework.core.audit import AuditLog
from osint_framework.core.cases import CaseStore
from osint_framework.core.engine import Engine
from osint_framework.core.schema import (
    Entity,
    Finding,
    ModuleResult,
    ModuleSpec,
    QueryContext,
    RunReport,
)
from osint_framework.integrations.imports import ImportValidationError, parse_import
from osint_framework.maintenance import delete_case_records, retention_plan
from osint_framework.modules.sitemap import SitemapModule
from osint_framework.planning import (
    ResearchIntent,
    format_research_plan,
    outcome_summary,
    plan_research,
)
from osint_framework.research import research, source_plan


def context(**kwargs):
    return QueryContext(query="example.org", input_type="domain", purpose="Synthetic research validation", authorized=True, **kwargs)


def case_with_evidence(state):
    store = CaseStore(state)
    case = store.create("Synthetic assessment case")
    findings = [Finding(source="fixture", subject=context().entity, relation="publishes_document",
                object=Entity(kind="url", value="https://example.org/report"), evidence_url=url,
                legal_basis="Synthetic fixture; no network", metadata={"excerpt": "The synthetic report was published for testing. " * 5})
                for url in ("https://example.org/source-a", "https://example.org/source-b")]
    store.add(case, RunReport(run_id="fixture", context=context(), graph={},
        results=[ModuleResult(module="fixture", status="ok", findings=findings)],
        coverage={"research_plan": plan_research(context(), sources=[])}))
    return store, case, findings


def test_phone_plan_discloses_no_web_search(monkeypatch):
    from osint_framework.core.credentials import KEY_NAMES
    for name in KEY_NAMES:
        monkeypatch.delenv(name, raising=False)
    phone = QueryContext(query="+12025550123", input_type="phone", purpose="Synthetic exposure audit", authorized=True)
    plan = plan_research(phone)
    assert plan["selected"] == ["phone_local"] and plan["online_sources"] == []
    assert "No online discovery will run" in format_research_plan(plan)
    assert any("subscriber" in gap for gap in plan["gaps"])


def test_guided_collection_avoids_duplicate_extractors():
    rows = source_plan(context(allowed_hosts=["example.org"], terms_url="https://example.org/terms"))
    names = {r["source"] for r in rows if r["selected"]}
    assert len(names & {"scrapy_pages", "structured_pages", "trafilatura_pages", "scrapling_pages", "webpage"}) == 1
    assert "sitemap" in names
    assert any("duplicate" in r["reason"] for r in rows)


def test_documents_plan_is_local_and_playbook_compatibility():
    plan = plan_research(context(), {"playbook": "documents"})
    assert not plan["selected"]
    with pytest.raises(ValueError, match="playbook needs"):
        plan_research(QueryContext(query="hello@example.org", input_type="email", purpose="Synthetic question", authorized=True), {"playbook": "website"})
    with pytest.raises(ValueError):
        ResearchIntent(question=" " * 10)


def test_assessments_validate_citations_preserve_revisions_and_flag_rejection(tmp_path):
    store, case, findings = case_with_evidence(tmp_path)
    body = dict(question="What does the public report establish?", assessment="The cited fixture publishes a report.",
                status="supported", supporting=[findings[0].id])
    save_answer(tmp_path, case, body)
    save_answer(tmp_path, case, {**body, "assessment": "A revised analyst interpretation of the fixture."})
    assert len(answers(tmp_path, case)) == 2
    review = review_case(tmp_path, case)
    assert len(review["assessments"]) == 1 and review["revision_count"] == 2
    assert len(review["possible_source_overlap"]) == 1
    assert findings[0].id in assessment_markdown(review)
    store.review(case, findings[0].id, "rejected", "Fixture later rejected")
    assert review_case(tmp_path, case)["assessments"][0]["citation_warnings"] == [findings[0].id]
    with pytest.raises(ValueError, match="Rejected"):
        save_answer(tmp_path, case, body)
    other = store.create("Unrelated fixture case")
    with pytest.raises(ValueError, match="selected case"):
        save_answer(tmp_path, other, body)
    assert len(store.reports(case)) == 1  # The immutable evidence was never edited.


@pytest.mark.parametrize("status,support,counter", [("supported", [], []), ("mixed", ["a"], []),
                                                    ("not_supported", [], []), ("mixed", ["a"], ["a"])])
def test_assessment_cannot_close_without_appropriate_evidence(status, support, counter):
    with pytest.raises(ValueError):
        Answer(question="Synthetic research question", assessment="Synthetic assessment text",
               status=status, supporting=support, counterevidence=counter)


def test_assessment_encryption_retention_and_deletion(tmp_path, monkeypatch):
    from osint_framework.core.vault import Vault
    Vault.initialize(tmp_path, "synthetic assessment passphrase")
    store, case, _ = case_with_evidence(tmp_path)
    save_answer(tmp_path, case, {"question": "Confidential synthetic question", "assessment": "This remains an open investigation question."})
    assert b"Confidential synthetic" not in store.path.read_bytes()
    with store.connect() as db:
        for table, field in (("cases", "created_at"), ("reports", "saved_at")):
            db.execute(f"UPDATE {table} SET {field}=?", ("2000-01-01T00:00:00+00:00",))
    assert not retention_plan(tmp_path, 30)["candidates"]
    delete_case_records(tmp_path, case, case)
    with store.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM research_assessments").fetchone()[0] == 0


async def test_engine_progress_reports_success_and_failure_without_secrets(tmp_path):
    audit = AuditLog(tmp_path)
    audit.accept_policy()
    class Source:
        spec = ModuleSpec(name="fixture", input_types=["domain"], description="Fixture", terms_url="https://example.org/")
        async def run(self, *_):
            raise ValueError("SECRET in provider response")
    events = []
    report = await Engine(audit).run(context(), [Source()], http=SimpleNamespace(request_count=0), progress=events.append)
    assert [e["status"] for e in events] == ["queued", "running", "error"]
    assert "SECRET" not in json.dumps(events) + report.model_dump_json()
    assert report.coverage["http_requests"] == 0


async def test_engine_cancel_and_broken_progress_handler_preserve_results(tmp_path):
    audit = AuditLog(tmp_path)
    audit.accept_policy()
    class Source:
        spec = ModuleSpec(name="fixture", input_types=["domain"], description="Fixture", terms_url="https://example.org/")
        async def run(self, *_):
            await asyncio.sleep(10)
            return []
    stop = threading.Event()
    def handler(event):
        if event["status"] == "running":
            stop.set()
        raise RuntimeError("Broken UI observer")
    report = await Engine(audit).run(context(), [Source()], http=SimpleNamespace(request_count=0), cancel_event=stop, progress=handler)
    assert report.results[0].status == "cancelled"


async def test_research_question_and_profile_saved_with_evidence(tmp_path):
    AuditLog(tmp_path).accept_policy()
    class Source:
        spec = ModuleSpec(name="fixture", input_types=["domain"], description="Fixture", terms_url="https://example.org/")
        async def run(self, *_):
            return []
    outcome = await research(context(), tmp_path, tmp_path / "out", http=SimpleNamespace(request_count=0),
        available={"fixture": Source()}, plan=[{"source": "fixture", "selected": True, "reason": ""}],
        intent={"question": "Which fixture evidence is available?", "profile": "quick"})
    assert outcome.report.coverage["profile"] == "quick"
    assert outcome.report.coverage["research_plan"]["intent"]["question"] == "Which fixture evidence is available?"
    assert "does not establish absence" in outcome_summary(outcome.report)


class SitemapHTTP:
    def __init__(self, xml, robots="User-agent: *\nAllow: /\n"):
        self.xml, self.robots, self.calls = xml, robots, []
    async def get_text(self, url, **kwargs):
        assert kwargs["pinned"] is True
        self.calls.append(url)
        return self.robots if url.endswith("robots.txt") else self.xml


async def test_sitemap_scope_dedup_dates_and_no_followup_fetch():
    http = SitemapHTTP('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        '<url><loc>https://example.org/about</loc><lastmod>2020-01-01</lastmod></url>'
        '<url><loc>https://example.org/about</loc></url>'
        '<url><loc>https://other.example.org/page</loc></url>'
        '<url><loc>https://example.org/private/record</loc></url></urlset>')
    result = await SitemapModule().run(context(allowed_hosts=["example.org"], terms_url="https://example.org/terms"), http)
    assert len(result) == 1 and result[0].object.value == "https://example.org/about"
    assert result[0].metadata["publisher_lastmod"] == "2020-01-01"
    assert result[0].metadata["page_fetched"] is False and len(http.calls) == 2


@pytest.mark.parametrize("xml", ['<!DOCTYPE x [<!ENTITY x "bad">]><urlset/>', '<!eNtItY x "bad"><urlset/>'])
async def test_sitemap_rejects_entity_declarations(xml):
    with pytest.raises(Exception, match="XML limits"):
        await SitemapModule().run(context(allowed_hosts=["example.org"], terms_url="https://example.org/terms"), SitemapHTTP(xml))


async def test_sitemap_respects_scope_and_robots():
    from osint_framework.core.http import SourceSkipped
    http = SitemapHTTP("<urlset/>")
    with pytest.raises(SourceSkipped):
        await SitemapModule().run(context(), http)
    assert http.calls == []
    http.robots = "User-agent: *\nDisallow: /sitemap.xml\n"
    with pytest.raises(SourceSkipped, match="disallows"):
        await SitemapModule().run(context(allowed_hosts=["example.org"], terms_url="https://example.org/terms"), http)
    assert len(http.calls) == 1


@pytest.mark.parametrize("tool,text,expected", [
    ("xurlfind3r", "https://example.org/a\nhttps://example.org/a\nhttps://example.org.evil.test/\n", "https://example.org/a"),
    ("xsubfind3r", "sub.example.org\nsub.example.org\nexample.org.evil.test\n", "sub.example.org")])
def test_discovery_imports_are_scoped_tentative_and_receipt_dated(tmp_path, tool, text, expected):
    path = tmp_path / "output.txt"
    path.write_text(text)
    findings = parse_import(tool, path, context())
    assert len(findings) == 1 and findings[0].object.value == expected
    assert findings[0].confidence == "tentative" and findings[0].metadata["timestamp_kind"] == "imported_at"
    path.write_text('{"unexpected": "json"}')
    with pytest.raises(ImportValidationError):
        parse_import(tool, path, context())


def test_plan_cli_no_accounts_and_assessment_command(tmp_path):
    result = CliRunner().invoke(app, ["plan", "example.org", "--playbook", "organization", "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["intent"]["playbook"] == "organization"
    _, case, _ = case_with_evidence(tmp_path)
    result = CliRunner().invoke(app, ["assessment", case, "--state", str(tmp_path)])
    assert result.exit_code == 0 and "Evidence and observation timeline" in result.output


def test_assessment_api_enforces_roles_and_case_isolation(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from osint_framework.team import TeamStore, create_app
    AuditLog(tmp_path).accept_policy()
    store, case, findings = case_with_evidence(tmp_path)
    team = TeamStore(tmp_path)
    tokens = {name: team.issue_token(name, role) for name, role in (("analyst", "analyst"), ("reader", "viewer"), ("outsider", "analyst"))}
    for name in ("analyst", "reader"):
        team.grant(name, case)
    client = TestClient(create_app(tmp_path, trusted_hosts=["testserver"]))
    route = f"/cases/{case}/assessment"
    def headers(name):
        return {"Authorization": "Bearer " + tokens[name]}
    assert client.get(route).status_code == 401
    assert client.get(route, headers=headers("outsider")).status_code == 403
    body = {"question": "What does the fixture establish?", "assessment": "It contains a synthetic report reference.",
            "status": "supported", "supporting": [findings[0].id]}
    assert client.post(route, headers=headers("reader"), json=body).status_code == 403
    response = client.post(route, headers=headers("analyst"), json=body)
    assert response.status_code == 201, response.text
    assert response.json()["actor"] == "analyst"
    assert len(client.get(route, headers=headers("reader")).json()["assessments"]) == 1
    assert len(client.get(route + "-history", headers=headers("reader")).json()) == 1
    body["supporting"] = ["not-in-this-case"]
    assert client.post(route, headers=headers("analyst"), json=body).status_code == 400
    assert len(store.reports(case)) == 1
