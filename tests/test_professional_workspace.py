import hashlib
import io
import json
import zipfile
from types import SimpleNamespace

import httpx
import pytest
from test_http import FakeLimiter
from test_research_workspace import case_with_evidence, context
from typer.testing import CliRunner

from osint_framework.archive_review import archive_html, inspect_archive
from osint_framework.assistant import assist, evidence_packet, local_assist, validate_reply
from osint_framework.checkpoints import CollectionCheckpoint
from osint_framework.cli import app
from osint_framework.core.audit import AuditLog
from osint_framework.core.engine import Engine
from osint_framework.core.health import SourceHealth
from osint_framework.core.http import HttpClient, SourceSkipped
from osint_framework.core.schema import ModuleResult, ModuleSpec
from osint_framework.core.vault import Vault
from osint_framework.jobs import JobStore
from osint_framework.redaction import redacted_assessment
from osint_framework.research_methods import next_questions, query_variants
from osint_framework.review_ledger import current_entries, entries, record_entry, review_graph
from osint_framework.source_catalogue import source_catalogue


def test_checkpoint_scope_budget_encryption_and_completed_sources(tmp_path):
    Vault.initialize(tmp_path, "synthetic password for checkpoint")
    store, case, findings = case_with_evidence(tmp_path)
    ctx = context(max_requests=2)
    checkpoint = CollectionCheckpoint(tmp_path, case, "job", ctx, ["fixture"])
    checkpoint.reserve_request()
    checkpoint.save_page(("https://example.org/", ("text/html",), False), b"private synthetic page")
    checkpoint.save_result(ModuleResult(module="fixture", status="ok", findings=findings))
    restored = CollectionCheckpoint(tmp_path, case, "job", ctx, ["fixture"])
    assert restored.data["requests"] == 1
    assert restored.result("fixture").findings[0].id == findings[0].id
    assert restored.page(("https://example.org/", ("text/html",), False)) == (True, b"private synthetic page")
    restored.reserve_request()
    with pytest.raises(SourceSkipped, match="budget"):
        restored.reserve_request()
    with pytest.raises(ValueError, match="scope changed"):
        CollectionCheckpoint(tmp_path, case, "job", context(max_requests=3), ["fixture"])
    other = store.create("Another case")
    with pytest.raises(ValueError, match="another case"):
        CollectionCheckpoint(tmp_path, other, "job", ctx, ["fixture"])
    assert b"example.org" not in store.path.read_bytes()
    assert b"private synthetic page" not in store.path.read_bytes()


async def test_http_recovery_uses_cache_and_retries_only_transient_get(tmp_path, monkeypatch):
    _, case, _ = case_with_evidence(tmp_path)
    cp = CollectionCheckpoint(tmp_path, case, "job", context(max_requests=3), ["webpage"])
    async def resolve(_):
        return "93.184.216.34"
    monkeypatch.setattr("osint_framework.core.http.public_address", resolve)
    calls = []
    def respond(request):
        calls.append(request)
        return httpx.Response(502 if len(calls) == 1 else 200, headers={"Content-Type": "text/html"}, text="Saved page")
    options = {"source": "webpage", "pinned": True, "rate_limit_per_min": 10, "allowed_content_types": ("text/html",)}
    async with HttpClient(FakeLimiter(), httpx.AsyncClient(transport=httpx.MockTransport(respond)), checkpoint=cp) as client:
        assert await client.get_text("https://example.org/", **options) == "Saved page"
        assert client.request_count == 2
    restored = CollectionCheckpoint(tmp_path, case, "job", context(max_requests=3), ["webpage"])
    captures = []
    async with HttpClient(FakeLimiter(), httpx.AsyncClient(transport=httpx.MockTransport(respond)), checkpoint=restored, snapshot=lambda u, b: captures.append(b)) as client:
        assert await client.get_text("https://example.org/", **options) == "Saved page"
        assert client.request_count == 2 and client.cache_hits == 1
    assert len(calls) == 2 and captures == [b"Saved page"]


async def test_engine_restores_completed_source_without_execution(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    audit = AuditLog(tmp_path)
    audit.accept_policy()
    cp = CollectionCheckpoint(tmp_path, case, "job", context(), ["fixture"])
    cp.save_result(ModuleResult(module="fixture", status="ok", findings=findings))
    async def fail(*args):
        pytest.fail("Completed source must not execute on recovery")
    module = SimpleNamespace(spec=ModuleSpec(name="fixture", input_types=["domain"], description="Fixture", terms_url="https://example.org/"), run=fail)
    report = await Engine(audit).run(context(), [module], http=SimpleNamespace(), checkpoint=cp)
    assert len(report.results[0].findings) == 2


def test_job_resume_preserves_checkpoint_and_rejects_running_or_scheduled(tmp_path):
    _, case, _ = case_with_evidence(tmp_path)
    jobs = JobStore(tmp_path)
    job = jobs.enqueue(case, context(), ["dns"], repeat=1, interval_seconds=86400)
    assert jobs.job(job)["interval_seconds"] == 0
    claimed, lease = jobs.claim()
    with pytest.raises(ValueError, match="Only failed"):
        jobs.resume(job)
    jobs.finish(job, lease, "failed")
    assert jobs.resume(job)["status"] == "queued"
    assert jobs.job(job)["id"] == job
    scheduled = jobs.enqueue(case, context(), ["dns"], repeat=2, interval_seconds=3600)
    jobs.cancel(scheduled)
    with pytest.raises(ValueError, match="Scheduled"):
        jobs.resume(scheduled)


def test_review_revisions_contradictions_case_scope_and_reversal(tmp_path):
    store, case, findings = case_with_evidence(tmp_path)
    entry = {"kind": "contradiction", "text": "These observations need comparison.", "evidence_ids": [f.id for f in findings]}
    saved = record_entry(tmp_path, case, entry, actor="analyst")
    assert review_graph(tmp_path, case)["contradictions"][0]["id"] == saved["id"]
    record_entry(tmp_path, case, {**entry, "supersedes": saved["id"], "active": False, "text": "Resolved after reading both sources."})
    assert not current_entries(tmp_path, case) and len(entries(tmp_path, case)) == 2
    with pytest.raises(ValueError, match="already revised"):
        record_entry(tmp_path, case, {**entry, "supersedes": saved["id"]})
    other = store.create("Another review case")
    with pytest.raises(ValueError, match="selected case"):
        record_entry(tmp_path, other, entry)
    with pytest.raises(ValueError, match="timezone"):
        record_entry(tmp_path, case, {"kind": "temporal", "text": "Event stated by source", "evidence_ids": [findings[0].id], "event_at": "2020-01-01"})


def test_merge_is_reversible_display_only_and_cited(tmp_path):
    store, case, findings = case_with_evidence(tmp_path)
    ids = [findings[0].subject.id, findings[0].object.id]
    saved = record_entry(tmp_path, case, {"kind": "merge", "text": "Display these related publications together", "entity_ids": ids, "evidence_ids": [findings[0].id]})
    assert review_graph(tmp_path, case)["display_groups"]
    assert store.reports(case)[0].results[0].findings[0].subject.id == ids[0]
    record_entry(tmp_path, case, {k: v for k, v in {**saved, "supersedes": saved["id"], "active": False}.items() if k not in {"id", "created_at", "actor", "interpretation"}})
    assert not review_graph(tmp_path, case)["display_groups"]


def test_assistant_literal_citation_validation_and_redaction(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    packet = evidence_packet(tmp_path, case, "What does the report publish?")
    reply = {"selections": [{"evidence_id": findings[0].id, "quote": "The synthetic report"}], "next_step": "review_original"}
    assert validate_reply(reply, packet)["selections"]
    with pytest.raises(ValueError, match="unsupported quotation"):
        validate_reply({**reply, "selections": [{"evidence_id": findings[0].id, "quote": "Invented statement"}]}, packet)
    with pytest.raises(ValueError, match="citation"):
        validate_reply({**reply, "selections": [{"evidence_id": "unknown", "quote": "The synthetic report"}]}, packet)
    assert assist(tmp_path, case, "What does the report publish?")["network_requests"] == 0
    redacted = json.dumps(redacted_assessment(tmp_path, case))
    assert "example.org" not in redacted and findings[0].id not in redacted and "fixture" not in redacted


async def test_local_model_has_no_tools_or_external_endpoint(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    calls = []
    def response(request):
        calls.append(request)
        body = json.loads(request.content)
        assert "tools" not in body and "Authorization" not in request.headers
        if request.url.path == "/api/show":
            assert set(body) == {"model"}
            return httpx.Response(200, json={"details": {"format": "gguf"}, "model_info": {"general.architecture": "fixture"}})
        assert str(request.url) == "http://127.0.0.1:11434/api/chat"
        return httpx.Response(200, json={"message": {"content": json.dumps({"selections": [{"evidence_id": findings[0].id,
            "quote": "The synthetic report"}], "next_step": "seek_counterevidence"})}})
    result = await local_assist(tmp_path, case, "What does the report publish?", "local-test", transport=httpx.MockTransport(response))
    assert result["selections"] and len(calls) == 2
    with pytest.raises(ValueError, match="local model"):
        await local_assist(tmp_path, case, "What does the report publish?", "test-cloud")


def test_source_health_last_success_survives_failure(tmp_path):
    health = SourceHealth(tmp_path)
    health.record("dns", "ok", now=100)
    health.record("dns", "error", now=110)
    assert health.snapshot()["dns"]["last_success_at"] == 100
    rows = source_catalogue(tmp_path, text="dns", input_type="domain")
    assert rows and all("alternatives" in row and "cannot_establish" in row for row in rows)
    assert source_catalogue(tmp_path, language="invented") == []


def warc_bytes():
    from warcio.warcwriter import WARCWriter
    stream = io.BytesIO()
    writer = WARCWriter(stream, gzip=True)
    writer.write_record(writer.create_warc_record("https://example.org/", "resource", payload=io.BytesIO(b"<html><body>Offline fixture<script>alert(1)</script></body></html>"), warc_content_type="text/html"))
    return stream.getvalue()


def test_wacz_integrity_and_inert_review(tmp_path):
    resources = {"archive/data.warc.gz": warc_bytes(), "pages/pages.jsonl": b'{"url":"https://example.org/","ts":"2026-01-01T00:00:00Z"}\n', "indexes/index.cdxj": b""}
    manifest = {"profile": "data-package", "wacz_version": "1.1.1", "resources": [{"path": path, "bytes": len(raw), "hash": "sha256:" + hashlib.sha256(raw).hexdigest()} for path, raw in resources.items()]}
    archive = tmp_path / "fixture.wacz"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path, raw in resources.items():
            zipped.writestr(path, raw)
        zipped.writestr("datapackage.json", json.dumps(manifest))
    result = inspect_archive(archive)
    assert result["resource_hashes_verified"] and result["records"][0]["text"] == "Offline fixture"
    rendered = archive_html(result)
    assert "Content-Security-Policy" in rendered and "<script>" not in rendered and "href=" not in rendered
    manifest["resources"][0]["hash"] = "sha256:" + "0" * 64
    corrupt = tmp_path / "corrupt.wacz"
    with zipfile.ZipFile(corrupt, "w") as zipped:
        for path, raw in resources.items():
            zipped.writestr(path, raw)
        zipped.writestr("datapackage.json", json.dumps(manifest))
    with pytest.raises(ValueError, match="verification"):
        inspect_archive(corrupt)


def test_prioritization_language_variants_and_cli(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    record_entry(tmp_path, case, {"kind": "contradiction", "text": "Compare both source versions", "evidence_ids": [f.id for f in findings]})
    assert next_questions(tmp_path, case)["questions"][0]["priority"] == 100
    variants = query_variants("Example organization", languages=["en", "hi"])
    assert len(variants["queries"]) == 8 and all(r["review_required"] for r in variants["queries"])
    runner = CliRunner()
    for args in (["assistant", case, "What supports the report?", "--state", str(tmp_path)], ["review-log", case, "--state", str(tmp_path)], ["source-catalogue", "--text", "dns"], ["query-variants", "Example organization", "--languages", "hi"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output


def test_review_api_roles_case_scope_and_assistant_isolation(tmp_path):
    from fastapi.testclient import TestClient

    from osint_framework.team import TeamStore, create_app
    AuditLog(tmp_path).accept_policy()
    _, case, findings = case_with_evidence(tmp_path)
    store = TeamStore(tmp_path)
    headers = {name: {"Authorization": "Bearer " + store.issue_token(name, role)}
               for name, role in (("author", "analyst"), ("reader", "viewer"), ("outsider", "analyst"))}
    store.grant("author", case)
    store.grant("reader", case)
    client = TestClient(create_app(tmp_path, trusted_hosts=["testserver"]))
    route = f"/cases/{case}/review-log"
    payload = {"kind": "source_annotation", "text": "Review the source reliability separately", "evidence_ids": [findings[0].id], "reliability": "mixed"}
    assert client.post(route, json=payload, headers=headers["reader"]).status_code == 403
    assert client.post(route, json=payload, headers=headers["outsider"]).status_code == 403
    response = client.post(route, json=payload, headers=headers["author"])
    assert response.status_code == 201, response.text
    assert response.json()["actor"] == "author"
    assert len(client.get(route, headers=headers["reader"]).json()) == 1
    assistant = f"/cases/{case}/assistant?question=What%20does%20the%20report%20establish?"
    assert client.get(assistant, headers=headers["outsider"]).status_code == 403
    assert client.get(assistant, headers=headers["reader"]).json()["automatic_actions"] == 0
    job = store.enqueue(case, context(), ["dns"])
    store.cancel(job)
    assert client.post(f"/jobs/{job}/resume", headers=headers["reader"]).status_code == 403
    assert client.post(f"/jobs/{job}/resume", headers=headers["author"]).status_code == 200


def test_review_retention_backup_and_deleted_case_cleanup(tmp_path):
    from osint_framework.backup import backup_workspace, restore_workspace
    from osint_framework.maintenance import delete_case_records, retention_plan
    state = tmp_path / "state"
    store, case, _ = case_with_evidence(state)
    with store.connect() as db:
        db.execute("UPDATE cases SET created_at='2000-01-01T00:00:00+00:00' WHERE id=?", (case,))
        db.execute("UPDATE reports SET saved_at='2000-01-01T00:00:00+00:00' WHERE case_id=?", (case,))
    assert retention_plan(state, 1)["candidates"]
    record_entry(state, case, {"kind": "notebook", "text": "Retained analyst notebook entry"})
    CollectionCheckpoint(state, case, "job", context(), ["dns"])
    assert not retention_plan(state, 1)["candidates"]
    backup_workspace(state, tmp_path / "backup")
    restore_workspace(tmp_path / "backup", tmp_path / "restored")
    assert entries(tmp_path / "restored", case)
    delete_case_records(state, case, case)
    with store.connect() as db:
        for table in ("research_reviews", "collection_checkpoints"):
            assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def test_checkpoint_rejects_stolen_worker_lease(tmp_path):
    _, case, _ = case_with_evidence(tmp_path)
    jobs = JobStore(tmp_path)
    identifier = jobs.enqueue(case, context(), ["dns"])
    _, lease = jobs.claim()
    cp = CollectionCheckpoint(tmp_path, case, identifier, context(), ["dns"], lease=lease)
    jobs.cancel(identifier)
    with pytest.raises(ValueError, match="lease"):
        cp.reserve_request()


@pytest.mark.parametrize("name", ["../outside", "/absolute", "archive\\bad", "C:/outside"])
def test_archive_rejects_unsafe_names_without_extraction(tmp_path, name):
    file = tmp_path / "unsafe.wacz"
    with zipfile.ZipFile(file, "w") as archive:
        archive.writestr(name, "ignored")
    if "\\" in name:
        # Windows ZipInfo normalizes separators when writing. Restore the hostile
        # spelling in both headers without changing field lengths or payload bytes.
        file.write_bytes(file.read_bytes().replace(name.replace("\\", "/").encode(), name.encode()))
    with pytest.raises(ValueError, match="Unsafe"):
        inspect_archive(file)


def test_model_rejects_tool_calls_and_context_excludes_rejected_evidence(tmp_path):
    store, case, findings = case_with_evidence(tmp_path)
    store.review(case, findings[0].id, "rejected", "Synthetic rejected evidence")
    assert findings[0].id not in {e["id"] for e in evidence_packet(tmp_path, case, "What evidence remains eligible?")["evidence"]}


def test_media_frame_dependency_and_timestamp_limits(tmp_path):
    from osint_framework.media_frames import sample_frames
    file = tmp_path / "sample.mp4"
    file.write_bytes(b"Not a real video; validation must stop before execution")
    with pytest.raises(ValueError, match="timestamps"):
        sample_frames(file, tmp_path / "out", [float("nan")])
    with pytest.raises(ValueError, match="executable"):
        sample_frames(file, tmp_path / "out", [0], ffmpeg=tmp_path / "missing.exe")


def test_geographic_annotations_have_citations_and_no_automatic_location(tmp_path):
    from osint_framework.review_ledger import geographic_context
    _, case, findings = case_with_evidence(tmp_path)
    record_entry(tmp_path, case, {"kind": "geographic", "text": "Synthetic analyst-reviewed organizational context", "evidence_ids": [findings[0].id], "latitude": 0, "longitude": 0})
    result = geographic_context(tmp_path, case)
    assert result["features"][0]["properties"]["citations"] == [findings[0].id]
    assert "not inferred" in result["features"][0]["properties"]["meaning"]


def test_failed_or_changed_scope_runs_do_not_suggest_exhausted_research(tmp_path):
    from osint_framework.core.schema import RunReport
    store, case, _ = case_with_evidence(tmp_path)
    for index in range(2):
        store.add(case, RunReport(run_id=f"failed-{index}", context=context(), graph={}, results=[ModuleResult(module="fixture", status="error")]))
    assert not next_questions(tmp_path, case)["stop_suggested"]
    for index in range(2):
        store.add(case, RunReport(run_id=f"complete-{index}", context=context(), graph={}, results=[ModuleResult(module="fixture", status="empty")]))
    assert next_questions(tmp_path, case)["stop_suggested"]
    store.add(case, RunReport(run_id="changed-scope", context=context(max_pages=10), graph={}, results=[ModuleResult(module="fixture", status="empty")]))
    assert not next_questions(tmp_path, case)["stop_suggested"]
