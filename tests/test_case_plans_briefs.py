import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from osint_framework.briefs import identity_brief, identity_brief_markdown
from osint_framework.case_plans import CasePlans, preview_plan
from osint_framework.core.audit import AuditLog
from osint_framework.core.cases import CaseStore
from osint_framework.core.schema import Entity, Finding, ModuleResult, QueryContext, RunReport
from osint_framework.integrations.imports import parse_import
from osint_framework.maintenance import delete_case_records, retention_plan, set_case_hold


def context(query="https://example.org/profiles/demo", kind="url"):
    return QueryContext(query=query, input_type=kind, purpose="Synthetic case workflow", authorized=True)


def save(store, case, ctx, findings):
    store.add(case, RunReport(run_id=str(uuid.uuid4()), context=ctx, graph={},
                              results=[ModuleResult(module="fixture", status="ok", findings=findings)]))


def claim(subject, obj, relation="self_reports_email", **metadata):
    return Finding(source="fixture", subject=subject, object=obj, relation=relation,
        evidence_url="https://example.org/evidence", legal_basis="Synthetic fixture", metadata=metadata)


def request(*seeds):
    return {"purpose": "Synthetic multi seed case", "authorized": True, "max_requests": 31,
            "seeds": list(seeds) or [{"type": "phone", "query": "+12025550123"},
                                    {"type": "email", "query": "hello@example.org"}]}


def test_plan_public_only_and_strict_shared_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "fixture-never-used")
    plan = preview_plan(request(), state=tmp_path)
    assert [e["context"]["max_requests"] for e in plan["entries"]] == [16, 15]
    assert plan["http_budget"] == plan["allocated_http_budget"] == 31
    assert "phone_local" in plan["entries"][0]["sources"]
    assert all(r["access"] == "no_key" for e in plan["entries"] for r in e["coverage"] if r["selected"])
    assert all("playwright_pages" not in e["sources"] for e in plan["entries"])
    unsupported = preview_plan(request({"type": "name", "query": "Synthetic Example"}), allowed_sources=set())
    assert unsupported["entries"][0]["status"] == "local_import_needed"
    assert unsupported["allocated_http_budget"] == 0


@pytest.mark.parametrize("change", [
    {"authorized": False}, {"purpose": ""}, {"max_requests": True}, {"max_requests": 201},
    {"max_requests": 1}, {"seeds": []},
    {"seeds": [{"type": "phone", "query": "+12025550123"}, {"type": "phone", "query": "+1 (202) 555-0123"}]},
    {"seeds": [{"query": "demo"}] * 11},
])
def test_invalid_plans_fail_before_queue(change):
    with pytest.raises(ValueError):
        preview_plan({**request(), **change})


def test_queue_is_atomic_idempotent_and_case_scoped(tmp_path):
    store = CasePlans(tmp_path)
    case, other = store.create("Synthetic case"), store.create("Other case")
    plan = store.create_plan(case, request())
    with pytest.raises(ValueError, match="policy"):
        store.queue_plan(case, plan["id"])
    AuditLog(tmp_path).accept_policy()
    with pytest.raises(ValueError, match="this case"):
        store.queue_plan(other, plan["id"])
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _: CasePlans(tmp_path).queue_plan(case, plan["id"]), range(4)))
    assert len(store.jobs(case)) == 2
    assert all(r["job_ids"] == results[0]["job_ids"] for r in results)
    assert sum(j["context"]["max_requests"] for j in store.jobs(case)) == 31


def test_queue_rolls_back_and_rechecks_server_allowlist(tmp_path, monkeypatch):
    store = CasePlans(tmp_path)
    case = store.create("Synthetic atomic plan")
    plan = store.create_plan(case, request())
    AuditLog(tmp_path).accept_policy()
    with pytest.raises(ValueError, match="readiness"):
        store.queue_plan(case, plan["id"], allowed_sources={"phone_local"})
    assert store.jobs(case) == []
    original = store.enqueue
    calls = []
    def fail_second(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise ValueError("Synthetic queue failure")
        return original(*args, **kwargs)
    monkeypatch.setattr(store, "enqueue", fail_second)
    with pytest.raises(ValueError, match="Synthetic queue failure"):
        store.queue_plan(case, plan["id"])
    assert store.jobs(case) == []
    assert store.plan(case, plan["id"])["status"] == "draft"


def test_brief_has_source_citations_directions_and_no_duplicate_self_loop(tmp_path):
    store = CaseStore(tmp_path)
    case = store.create("Synthetic evidence brief")
    ctx = context()
    profile = Entity(kind="profile", value=ctx.query)
    email = Entity(kind="email", value="hello@example.org")
    link, loop = claim(profile, email), claim(email, email)
    save(store, case, ctx, [link, loop])
    save(store, case, context(email.value, "email"), [])
    store.review(case, loop.id, "accepted", "Synthetic review")
    brief = identity_brief(tmp_path, case)
    contact = brief["sections"]["contact_points"][0]
    assert contact["accepted_evidence"] == 1 and contact["evidence_count"] == 2
    assert brief["convergent_leads"]
    assert brief["evidence"][link.id]["evidence_url"] == link.evidence_url
    assert brief["evidence"][link.id]["subject_id"] == profile.id
    paths = [p for p in contact["seed_connections"] if p["hops"]]
    assert paths[0]["steps"][0]["evidence_ids"] == [link.id]
    assert paths[0]["seed_match"] == "exact_profile_url"
    store.review(case, link.id, "rejected", "Synthetic wrong attribution")
    assert not identity_brief(tmp_path, case)["convergent_leads"]
    assert identity_brief(tmp_path, case, include_unreviewed=False)["summary"]["usable_evidence"] == 1


@pytest.mark.parametrize("kind,value,relation", [
    ("name", "Common Person", "self_reports_name"),
    ("username", "common_handle", "observed_profile"),
    ("domain", "example.org", "observed_with"),
    ("email", "common@example.org", "search_result"),
    ("profile", "https://example.org/candidate", "unqueried_profile_candidate"),
])
def test_common_attributes_and_candidates_never_bridge_people(tmp_path, kind, value, relation):
    store = CaseStore(tmp_path)
    case = store.create("False positive benchmark")
    for suffix in ("alice", "bob"):
        ctx = context("https://example.org/" + suffix)
        save(store, case, ctx, [claim(Entity(kind="profile", value=ctx.query), Entity(kind=kind, value=value), relation)])
    brief = identity_brief(tmp_path, case)
    assert not brief["convergent_leads"]
    assert not any(item["seed_connections"] for group in brief["sections"].values() for item in group)


def test_brief_restrictions_truncation_and_markdown_injection(tmp_path):
    store = CaseStore(tmp_path)
    case = store.create('Synthetic ![image](https://bad.example) <script>')
    ctx = context()
    restricted = claim(ctx.entity, Entity(kind="email", value="restricted@example.org"),
                       stix_object_marking_refs=["marking-definition--fixture"])
    normal = claim(ctx.entity, Entity(kind="name", value="![image](https://bad.example)"))
    save(store, case, ctx, [restricted, normal])
    brief = identity_brief(tmp_path, case, max_entities=1)
    assert brief["summary"]["restricted_evidence_excluded"] == 1
    assert brief["summary"]["entities_truncated"]
    assert "restricted@example.org" not in json.dumps(brief)
    markdown = identity_brief_markdown(brief)
    assert "![image](" not in markdown and "<script>" not in markdown


def profile_record():
    return {"schema_version": "public-profile-v1", "profile_url": context().query,
        "source_url": "https://example.org/profiles/demo", "observed_at": "2026-01-01T00:00:00Z",
        "collection_basis": "Synthetic subject provided fixture", "visibility": "subject_provided",
        "claims": [{"type": "email", "value": "hello@example.org", "excerpt": "Contact: hello@example.org"}]}


def test_profile_import_strict_scope_provenance_and_future_timestamps(tmp_path):
    file = tmp_path / "profile.json"
    record = profile_record()
    file.write_text(json.dumps(record))
    found = parse_import("public_profile", file, context())
    assert found[0].subject.kind == "profile" and found[0].confidence == "tentative"
    assert found[0].metadata["import_sha256"] and found[0].metadata["excerpt"]
    for mutation in ({"profile_url": "https://example.org/other"}, {"visibility": "private"},
                     {"password": "unexpected"}, {"observed_at": "2099-01-01T00:00:00Z"},
                     {"observed_at": ""}, {"claims": [{"type": "home_address", "value": "x", "excerpt": "x"}]}):
        file.write_text(json.dumps({**record, **mutation}))
        with pytest.raises(ValueError):
            parse_import("public_profile", file, context())


def test_hold_blocks_deletion_and_recent_activity_resets_retention(tmp_path):
    store = CasePlans(tmp_path)
    case = store.create("Synthetic retention case")
    with store.connect() as db:
        db.execute("UPDATE cases SET created_at='2020-01-01T00:00:00+00:00' WHERE id=?", (case,))
    assert retention_plan(tmp_path, 90)["candidates"][0]["case_id"] == case
    store.note(case, "Recent synthetic note")
    assert retention_plan(tmp_path, 90)["candidates"] == []
    set_case_hold(tmp_path, case, True, "Preserve synthetic evidence")
    assert retention_plan(tmp_path, 90)["held_cases_excluded"] == [case]
    with pytest.raises(ValueError, match="on hold"):
        delete_case_records(tmp_path, case, case)
    store.create_plan(case, request())
    set_case_hold(tmp_path, case, False, "Synthetic hold release")
    assert delete_case_records(tmp_path, case, case)["deleted_case_id"] == case


def test_encrypted_plans_do_not_store_seed_or_reason_in_plaintext(tmp_path, monkeypatch):
    from osint_framework.core.vault import Vault
    pytest.importorskip("cryptography")
    password = "Synthetic encryption passphrase"
    Vault.initialize(tmp_path, password)
    monkeypatch.setenv("OSINT_VAULT_PASSPHRASE", password)
    store = CasePlans(tmp_path)
    case = store.create("Encrypted case")
    plan = store.create_plan(case, request())
    set_case_hold(tmp_path, case, True, "sensitive hold reason")
    assert store.plan(case, plan["id"])["plan"]["request"]["seeds"][0]["query"] == "+12025550123"
    raw = store.path.read_bytes()
    assert b"hello@example.org" not in raw and b"sensitive hold reason" not in raw


def test_media_exact_duplicates_and_metadata_bounds(tmp_path):
    Image = pytest.importorskip("PIL.Image")
    from osint_framework.media import inspect_image
    file = tmp_path / "synthetic.png"
    Image.new("RGB", (16, 8), color="blue").save(file)
    result = inspect_image(file)
    assert result["width"] == 16 and len(result["sha256"]) == 64 and len(result["dhash"]) == 16
    assert result == inspect_image(file)
    file.write_bytes(b"invalid image")
    with pytest.raises(ValueError, match="Unsupported"):
        inspect_image(file)


def test_api_case_plans_and_hold_roles(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from osint_framework.team import TeamStore, create_app
    AuditLog(tmp_path).accept_policy()
    store = TeamStore(tmp_path)
    tokens = {name: store.issue_token(name, role) for name, role in
              (("admin", "admin"), ("alice", "analyst"), ("bob", "analyst"), ("reader", "viewer"))}
    case = store.create("API synthetic case")
    store.grant("alice", case)
    store.grant("reader", case)
    with TestClient(create_app(tmp_path, allowed_sources={"phone_local"}, trusted_hosts=["testserver"])) as client:
        def auth(name):
            return {"Authorization": "Bearer " + tokens[name]}
        path = f"/cases/{case}/plans"
        assert client.post(path, json=request(), headers=auth("bob")).status_code == 403
        assert client.post(path, json=request(), headers=auth("reader")).status_code == 403
        response = client.post(path, json=request(), headers=auth("alice"))
        assert response.status_code == 201, response.text
        plan = response.json()
        assert plan["plan"]["entries"][1]["sources"] == []
        assert client.get(path, headers=auth("reader")).status_code == 200
        queued = client.post(path + f"/{plan['id']}/queue", headers=auth("alice"))
        assert queued.status_code == 202, queued.text
        assert len(queued.json()["job_ids"]) == 1
        assert store.job(queued.json()["job_ids"][0])["actor"] == "alice"
        for name in ("bob", "reader"):
            assert client.get(f"/cases/{case}/identity-brief", headers=auth(name)).status_code == (403 if name == "bob" else 200)
        body = {"active": True, "reason": "Synthetic evidence hold"}
        assert client.post(f"/cases/{case}/hold", json=body, headers=auth("alice")).status_code == 403
        assert client.post(f"/cases/{case}/hold", json=body, headers=auth("admin")).status_code == 200
        assert client.get("/openapi.json", headers=auth("admin")).status_code == 200


def test_cli_offline_profile_and_brief(tmp_path):
    from typer.testing import CliRunner

    from osint_framework.cli import app
    store = CaseStore(tmp_path / "state")
    case = store.create("Synthetic CLI case")
    file = tmp_path / "profile.json"
    file.write_text(json.dumps(profile_record()))
    found = parse_import("public_profile", file, context())
    save(store, case, context(), found)
    runner = CliRunner()
    result = runner.invoke(app, ["identity-brief", case, "--state", str(store.directory), "--format", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["evidence"][found[0].id]["import_sha256"]
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(request()))
    result = runner.invoke(app, ["case-plan", "preview", str(plan)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["http_budget"] == 31
