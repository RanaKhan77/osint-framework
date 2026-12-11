import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from osint_framework.analysis import search_evidence
from osint_framework.benchmark import evaluate
from osint_framework.core.audit import AuditLog
from osint_framework.core.cases import CaseStore
from osint_framework.core.engine import Engine
from osint_framework.core.health import SourceHealth
from osint_framework.core.schema import (
    Entity,
    Finding,
    ModuleResult,
    ModuleSpec,
    QueryContext,
    RunReport,
)
from osint_framework.core.vault import Vault
from osint_framework.followups import Followups


def context():
    return QueryContext(query="example.org", input_type="domain", purpose="Synthetic quality test", authorized=True)


def populated(state, *, restricted=False):
    AuditLog(state).accept_policy()
    store = Followups(state)
    case = store.create("Quality fixture")
    finding = Finding(source="fixture", subject=context().entity, object=Entity(kind="domain", value="child.example.org"),
        relation="observed", evidence_url="https://example.org/", legal_basis="Synthetic labelled fixture",
        metadata={"stix_object_marking_refs": ["restriction"]} if restricted else {})
    report = RunReport(run_id="fixture", context=context(), results=[ModuleResult(module="fixture", status="ok", findings=[finding])], graph={})
    store.add(case, report)
    return store, case, finding


def test_benchmark_measures_misses_instead_of_always_passing(tmp_path):
    assert evaluate()["passed"]
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"format": "osint-labelled-imports-v1", "cases": [{"id": "counterexample",
        "tool": "gau", "input_type": "domain", "query": "example.org", "content": "https://example.org/\n",
        "expected": [{"kind": "url", "value": "https://missing.example.org/"}]}]}))
    result = evaluate(path)
    assert not result["passed"] and result["fp"] == 1 and result["fn"] == 1 and result["f1"] == 0


@pytest.mark.parametrize("encrypted", [False, True])
def test_proposals_require_single_approval_and_preserve_vault(tmp_path, encrypted):
    if encrypted:
        pytest.importorskip("cryptography")
        Vault.initialize(tmp_path, "Synthetic review passphrase")
    store, case, finding = populated(tmp_path)
    proposals = store.propose(case)
    assert len(proposals) == 1 and proposals[0]["finding_id"] == finding.id and store.jobs(case) == []
    identifier = proposals[0]["id"]
    assert len(store.propose(case)) == 1
    result = store.decide(case, identifier, approve=True, reason="Authorized child domain research")
    assert store.job(result["job_id"])["context"]["query"] == "child.example.org"
    with pytest.raises(ValueError, match="pending"):
        store.decide(case, identifier, approve=True, reason="Authorized duplicate attempt")
    if encrypted:
        assert b"child.example.org" not in store.path.read_bytes()


def test_rejected_and_restricted_evidence_cannot_trigger_queries(tmp_path):
    store, case, finding = populated(tmp_path)
    proposal = store.propose(case)[0]
    store.review(case, finding.id, "rejected", "Incorrect fixture claim")
    with pytest.raises(ValueError, match="rejected"):
        store.decide(case, proposal["id"], approve=True, reason="Authorized test rejection")
    other, other_case, _ = populated(tmp_path / "restricted", restricted=True)
    assert other.propose(other_case) == []
    assert store.jobs(case) == []


def test_concurrent_approval_queues_exactly_once(tmp_path):
    store, case, _ = populated(tmp_path)
    identifier = store.propose(case)[0]["id"]
    def approve(_):
        try:
            return Followups(tmp_path).decide(case, identifier, approve=True, reason="Authorized concurrent review")
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(approve, range(2)))
    assert sum(result is not None for result in results) == 1 and len(store.jobs(case)) == 1


def test_provider_health_pause_expiry_and_success_recovery(tmp_path):
    health = SourceHealth(tmp_path)
    for now in (100, 101, 102):
        health.record("fixture", "error", now=now)
    assert health.snapshot(now=103)["fixture"]["paused"]
    assert not health.snapshot(now=1003)["fixture"]["paused"]
    health.record("fixture", "ok", now=1003)
    assert health.snapshot(now=1003)["fixture"]["consecutive"] == 0
    assert "query" not in str(health.snapshot(now=1003))


async def test_paused_provider_is_not_called(tmp_path):
    AuditLog(tmp_path).accept_policy()
    engine = Engine(AuditLog(tmp_path))
    for _ in range(3):
        engine.health.record("fixture", "error")
    async def forbidden(*_):
        pytest.fail("Paused provider should not be called")
    module = SimpleNamespace(spec=ModuleSpec(name="fixture", input_types=["domain"], description="fixture", terms_url="https://example.org/"), run=forbidden)
    report = await engine.run(context(), [module], http=object())
    assert report.results[0].status == "skipped" and "paused" in report.results[0].message


def test_summary_pagination_and_streaming_search_avoid_eager_reports(tmp_path, monkeypatch):
    store, case, _ = populated(tmp_path)
    def forbidden(*_, **__):
        pytest.fail("Filtered search must not eagerly load all reports")
    monkeypatch.setattr(CaseStore, "reports", forbidden)
    assert search_evidence(tmp_path, case, "child")["matches"]
    assert store.report_summaries(case, limit=1)["total"] == 1
    with pytest.raises(ValueError, match="scan budget"):
        list(store.iter_reports(case, max_bytes=10))


async def test_followup_api_roles_and_source_allowlist(tmp_path):
    httpx = pytest.importorskip("httpx")
    pytest.importorskip("fastapi")
    from osint_framework.team import TeamStore, create_app
    store, case, _ = populated(tmp_path)
    proposal = store.propose(case)[0]
    team = TeamStore(tmp_path)
    viewer, analyst = team.issue_token("viewer", "viewer"), team.issue_token("analyst", "analyst")
    team.grant("viewer", case)
    team.grant("analyst", case)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(tmp_path, allowed_sources=["dns"])), base_url="http://localhost") as client:
        url = f"/cases/{case}/followups/{proposal['id']}/review"
        body = {"approve": True, "reason": "Authorized domain review"}
        assert (await client.post(url, json=body, headers={"Authorization": "Bearer " + viewer})).status_code == 403
        response = await client.post(url, json=body, headers={"Authorization": "Bearer " + analyst})
        assert response.status_code == 200
        assert store.job(response.json()["job_id"])["sources"] == ["dns"]


async def test_read_only_deployment_probes_validate_auth(tmp_path):
    httpx = pytest.importorskip("httpx")
    pytest.importorskip("fastapi")
    from osint_framework.acceptance import check_deployment
    from osint_framework.team import TeamStore, create_app
    AuditLog(tmp_path).accept_policy()
    token = TeamStore(tmp_path).issue_token("analyst", "analyst")
    result = await check_deployment("http://localhost", token, transport=httpx.ASGITransport(app=create_app(tmp_path)))
    assert result["passed"] and token not in json.dumps(result)
    with pytest.raises(ValueError, match="HTTPS"):
        await check_deployment("http://example.org", token)
