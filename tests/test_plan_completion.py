import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from osint_framework.analysis import analyze_case
from osint_framework.checkpoints import CollectionCheckpoint
from osint_framework.core.cases import CaseStore
from osint_framework.core.schema import Entity, Finding, ModuleResult, QueryContext, RunReport
from osint_framework.jobs import JobStore
from osint_framework.media_duplicates import compare_images
from osint_framework.organization_review import review_organizations
from osint_framework.research_evaluation import evaluate_research


def ctx(**options):
    return QueryContext(query="example.org", input_type="domain", purpose="Synthetic plan acceptance", authorized=True, **options)


def finding(kind, value, *, number=1, metadata=None):
    return Finding(source="fixture", subject=ctx().entity, object=Entity(kind=kind, value=value),
        relation="source_mentions", evidence_url=f"https://example.org/{number}", legal_basis="Fictional local fixture", metadata=metadata or {})


def save(store, case, run, findings, context=None):
    store.add(case, RunReport(run_id=run, context=context or ctx(), graph={}, results=[ModuleResult(module="fixture", status="ok", findings=findings)]))


def test_organization_candidates_are_cited_exclude_people_and_rejected_records(tmp_path):
    store = CaseStore(tmp_path)
    case = store.create("Organization review fixture")
    a, b = finding("organization", "Aurora Research Ltd"), finding("organization", "Aurora Research Incorporated", number=2)
    people = [finding(kind, value, number=3) for kind, value in (("name", "Aurora Research"), ("phone", "+12025550123"), ("email", "aurora@example.org"))]
    save(store, case, "one", [a, b, *people])
    result = review_organizations(tmp_path, case)
    assert len(result["records"]) == 2 and len(result["candidates"]) == 1
    assert set(result["candidates"][0]["evidence_ids"]) == {a.id, b.id}
    assert result["automatic_merges"] == 0
    store.review(case, b.id, "rejected", "Synthetic rejection")
    assert not review_organizations(tmp_path, case)["candidates"]


def test_conflicting_legal_records_stay_flagged(tmp_path):
    store = CaseStore(tmp_path)
    case = store.create("Conflicting registry fixture")
    rows = [finding("record", "LEI:" + lei, number=i, metadata={"legal_name": "Aurora Research", "jurisdiction": country})
            for i, (lei, country) in enumerate((("5493001KJTIIGC8Y1R12", "US"), ("5493001KJTIIGC8Y1R13", "GB")))]
    save(store, case, "one", rows)
    result = review_organizations(tmp_path, case)["candidates"][0]
    assert result["recommendation"] == "keep_separate_pending_review"
    assert set(result["conflicting_fields"]) == {"lei", "jurisdiction"}


@pytest.mark.parametrize("change", [{"search_terms": ["correction"]}, {"search_languages": ["hi"]}])
def test_changed_queries_do_not_imply_disappearance(tmp_path, change):
    store = CaseStore(tmp_path)
    case = store.create("Changed research scope")
    save(store, case, "first", [finding("domain", "child.example.org")])
    save(store, case, "second", [], ctx(**change))
    comparison = analyze_case(tmp_path, case)["comparisons"][0]
    assert not comparison["comparable"] and comparison["not_returned_evidence_ids"] == []


def test_image_comparison_reports_exact_similarity_and_errors(tmp_path):
    image = pytest.importorskip("PIL.Image")
    a = image.new("RGB", (64, 64))
    a.putdata([((x * 31 + y * 17) % 256, (y * 47) % 256, (x * 11) % 256) for y in range(64) for x in range(64)])
    a.save(tmp_path / "original.png")
    (tmp_path / "copy.png").write_bytes((tmp_path / "original.png").read_bytes())
    a.save(tmp_path / "reencoded.bmp")
    image.new("RGB", (16, 16), "red").save(tmp_path / "red.png")
    image.new("RGB", (16, 16), "blue").save(tmp_path / "blue.png")
    (tmp_path / "bad.png").write_bytes(b"invalid")
    result = compare_images(tmp_path)
    assert result["network_requests"] == 0 and len(result["errors"]) == 1
    assert any(r["kind"] == "identical_bytes" for r in result["matches"])
    assert any(r["kind"] == "visual_similarity_candidate" for r in result["matches"])
    assert not any(set(r["files"]) == {"red.png", "blue.png"} for r in result["matches"])
    assert {p.name for p in tmp_path.iterdir()} == {"original.png", "copy.png", "reencoded.bmp", "red.png", "blue.png", "bad.png"}


def test_research_benchmark_detects_wrong_labels_instead_of_unconditional_pass(tmp_path):
    result = evaluate_research()
    assert result["passed"] and len(result["cases"]) == 28
    from osint_framework import research_evaluation
    data = json.loads((Path(research_evaluation.__file__).parent / "data/research-evaluation-v1.json").read_text(encoding="utf-8"))
    data["cases"][0]["expected_pairs"] = []
    file = tmp_path / "wrong-label.json"
    file.write_text(json.dumps(data), encoding="utf-8")
    result = evaluate_research(file)
    assert not result["passed"] and result["organization_candidate_metrics"]["fp"] == 1


def test_assistant_flags_unsupported_numbers_and_dropped_qualifications():
    from osint_framework.assistant import validate_research_reply
    packet = {"evidence": [{"id": "a", "excerpt": "The 9-unit contract was not approved.", "source": "fixture", "observed_at": "2026-01-01T00:00:00Z"}]}
    reply = {"next_step": "review_original", "interpretations": [{"text": "The 12-unit contract was approved.", "evidence_ids": ["a"],
              "counterevidence_ids": [], "uncertainty": "Synthetic claim needs review."}]}
    result = validate_research_reply(reply, packet)
    assert len(result["interpretations"][0]["support_warnings"]) == 2
    assert not result["semantic_support_verified"] and result["automatic_actions"] == 0


def test_abrupt_worker_exit_preserves_checkpoint_budget_and_requires_explicit_resume(tmp_path):
    script = r'''
import os, sys
from pathlib import Path
from osint_framework.core.audit import AuditLog
from osint_framework.core.schema import QueryContext, ModuleResult
from osint_framework.jobs import JobStore
from osint_framework.checkpoints import CollectionCheckpoint
state=Path(sys.argv[1])
AuditLog(state).accept_policy()
store=JobStore(state)
case=store.create("Abrupt exit fixture")
context=QueryContext(query="example.org",input_type="domain",purpose="Synthetic crash recovery",authorized=True,max_requests=2)
job_id=store.enqueue(case,context,["dns"])
job,lease=store.claim()
cp=CollectionCheckpoint(state,case,job_id,context,["dns"],lease=lease)
cp.reserve_request()
cp.save_page(["https://example.org/"],b"synthetic preserved content")
cp.save_result(ModuleResult(module="dns",status="empty"))
os._exit(73)
'''
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    completed = subprocess.run([sys.executable, "-c", script, str(tmp_path)], env=environment, timeout=30,
                               capture_output=True, creationflags=0x08000000 if os.name == "nt" else 0)
    assert completed.returncode == 73, completed.stderr.decode(errors="replace")
    store = JobStore(tmp_path)
    job = store.jobs()[0]
    assert job["status"] == "running" and store.claim(now=time.time() + 100) is None
    assert store.job(job["id"])["status"] == "stale"
    store.resume(job["id"])
    assert store.job(job["id"])["status"] == "queued"
    checkpoint = CollectionCheckpoint(tmp_path, job["case_id"], job["id"], QueryContext.model_validate(job["context"]), ["dns"])
    assert checkpoint.data["requests"] == 1 and checkpoint.result("dns").status == "empty"
    assert checkpoint.page(["https://example.org/"])[1] == b"synthetic preserved content"
    checkpoint.reserve_request()
    from osint_framework.core.http import SourceSkipped
    with pytest.raises(SourceSkipped):
        checkpoint.reserve_request()
