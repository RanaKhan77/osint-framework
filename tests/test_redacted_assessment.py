"""Regression tests for the redacted_assessment privacy export.

Exercises the allowlisted shape, the documented omission contract, digest
correctness against an independent recomputation, and digest sensitivity to
structural changes, on synthetic offline fixtures only (issue #58).
"""

import hashlib
import json

from test_research_workspace import case_with_evidence, context

from osint_framework.assessment import save_answer
from osint_framework.core.cases import CaseStore
from osint_framework.core.schema import Entity, Finding, ModuleResult, RunReport
from osint_framework.planning import plan_research
from osint_framework.redaction import redacted_assessment

EXPECTED_OMITTED = [
    "case identity",
    "identifiers",
    "URLs",
    "dates",
    "excerpts",
    "analyst text",
    "notes",
    "artifacts",
    "original evidence IDs",
]
ALLOWED_TOP_LEVEL = {
    "schema_version",
    "records",
    "assessment_statuses",
    "omitted",
    "note",
    "export_sha256",
}
ALLOWED_RECORD = {"evidence", "source", "review", "confidence", "handling_restrictions_present"}


def digest_of(body):
    redacted_body = {key: value for key, value in body.items() if key != "export_sha256"}
    return hashlib.sha256(json.dumps(redacted_body, sort_keys=True).encode()).hexdigest()


def case_with_optional_markings(state, marked):
    """The house fixture, optionally with a handling-restriction marking on the first finding."""
    store = CaseStore(state)
    case = store.create("Synthetic assessment case")

    def metadata(index):
        base = {"excerpt": "The synthetic report was published for testing. " * 5}
        if marked and index == 0:
            base["stix_object_marking_refs"] = ["marking-definition-fixture"]
        return base

    findings = [
        Finding(
            source="fixture",
            subject=context().entity,
            relation="publishes_document",
            object=Entity(kind="url", value="https://example.org/report"),
            evidence_url=url,
            legal_basis="Synthetic fixture; no network",
            metadata=metadata(index),
        )
        for index, url in enumerate(("https://example.org/source-a", "https://example.org/source-b"))
    ]
    store.add(
        case,
        RunReport(
            run_id="fixture",
            context=context(),
            graph={},
            results=[ModuleResult(module="fixture", status="ok", findings=findings)],
            coverage={"research_plan": plan_research(context(), sources=[])},
        ),
    )
    return store, case, findings


def test_redacted_export_allowlisted_shape_and_omission_contract(tmp_path):
    _, case, _ = case_with_evidence(tmp_path)
    body = redacted_assessment(tmp_path, case)
    assert body["schema_version"] == "redacted-research-summary-v1"
    assert set(body) == ALLOWED_TOP_LEVEL
    assert body["omitted"] == EXPECTED_OMITTED
    assert body["assessment_statuses"] == []
    assert [record["source"] for record in body["records"]] == ["S1", "S1"]
    assert [record["evidence"] for record in body["records"]] == ["E1", "E2"]
    for record in body["records"]:
        assert set(record) == ALLOWED_RECORD
        assert record["source"].startswith("S")
        assert record["evidence"].startswith("E")


def test_export_digest_is_independently_recomputed_and_deterministic(tmp_path):
    _, case, findings = case_with_evidence(tmp_path)
    first = redacted_assessment(tmp_path, case)
    second = redacted_assessment(tmp_path, case)
    assert first == second
    assert first["export_sha256"] == digest_of(first)
    raw = json.dumps(first)
    for forbidden in (
        "example.org",
        findings[0].id,
        "fixture",
        "The synthetic report",
        "Synthetic assessment case",
    ):
        assert forbidden not in raw


def test_assessment_status_change_changes_the_digest(tmp_path):
    state_open, state_supported = tmp_path / "open", tmp_path / "supported"
    _, case_open, _ = case_with_evidence(state_open)
    _, case_supported, findings_supported = case_with_evidence(state_supported)
    save_answer(
        state_open,
        case_open,
        {
            "question": "What do the sources publish?",
            "assessment": "The pages document one synthetic publication.",
            "status": "open",
        },
    )
    save_answer(
        state_supported,
        case_supported,
        {
            "question": "What do the sources publish?",
            "assessment": "The pages document one synthetic publication.",
            "status": "supported",
            "supporting": [findings_supported[0].id],
        },
    )
    export_open = redacted_assessment(state_open, case_open)
    export_supported = redacted_assessment(state_supported, case_supported)
    assert export_open["assessment_statuses"] == ["open"]
    assert export_supported["assessment_statuses"] == ["supported"]
    assert export_open["export_sha256"] != export_supported["export_sha256"]
    raw = json.dumps(export_supported)
    for forbidden in ("What do the sources publish?", "The pages document one synthetic publication."):
        assert forbidden not in raw


def test_restriction_and_review_changes_enter_the_digest(tmp_path):
    plain, marked = tmp_path / "plain", tmp_path / "marked"
    _, case_plain, _ = case_with_optional_markings(plain, marked=False)
    _, case_marked, _ = case_with_optional_markings(marked, marked=True)
    export_plain = redacted_assessment(plain, case_plain)
    export_marked = redacted_assessment(marked, case_marked)
    assert export_plain["records"][0]["handling_restrictions_present"] is False
    assert export_marked["records"][0]["handling_restrictions_present"] is True
    assert export_plain["export_sha256"] != export_marked["export_sha256"]

    reviewed = tmp_path / "reviewed"
    store, case_reviewed, findings = case_with_optional_markings(reviewed, marked=False)
    before = redacted_assessment(reviewed, case_reviewed)
    store.review(case_reviewed, findings[0].id, "rejected", "Synthetic rejection for the digest test")
    after = redacted_assessment(reviewed, case_reviewed)
    assert [record["review"] for record in after["records"]] == ["rejected", "unreviewed"]
    assert before["export_sha256"] != after["export_sha256"]
    assert "Synthetic rejection for the digest test" not in json.dumps(after)
