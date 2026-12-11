"""Cited analyst assessments and deterministic case reviews; no model-generated facts."""

import hashlib
import json
import uuid
from collections import defaultdict
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .core.audit import AuditLog
from .core.cases import CaseStore
from .core.schema import utcnow
from .planning import outcome_summary


class Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=8, max_length=500)
    assessment: str = Field(min_length=8, max_length=5000)
    status: Literal["open", "supported", "mixed", "not_supported"] = "open"
    supporting: list[str] = Field(default_factory=list, max_length=100)
    counterevidence: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def validate_answer(self):
        self.question, self.assessment = self.question.strip(), self.assessment.strip()
        if len(self.question) < 8 or len(self.assessment) < 8:
            raise ValueError("Question and assessment each require at least 8 characters")
        if set(self.supporting) & set(self.counterevidence):
            raise ValueError("A citation cannot be both supporting and counterevidence in one assessment")
        if self.status == "supported" and not self.supporting:
            raise ValueError("A supported assessment needs at least one supporting citation")
        if self.status == "mixed" and not (self.supporting and self.counterevidence):
            raise ValueError("A mixed assessment needs supporting and counterevidence citations")
        if self.status == "not_supported" and not self.counterevidence:
            raise ValueError("Not-supported assessments require counterevidence; absence alone is not disproof")
        return self


def save_answer(state, case_id, answer, *, actor="local"):
    answer = Answer.model_validate(answer)
    store = CaseStore(state)
    store.get(case_id)
    evidence = {r["finding"].id: r for r in store.evidence(case_id)}
    cited = set(answer.supporting + answer.counterevidence)
    if cited - evidence.keys():
        raise ValueError("Every citation must identify evidence in the selected case")
    if any(evidence[key]["review"]["decision"] == "rejected" for key in cited):
        raise ValueError("Rejected evidence cannot support an assessment; review the evidence first")
    identifier, created = str(uuid.uuid4()), utcnow().isoformat()
    payload = {**answer.model_dump(), "actor": actor}
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT COUNT(*) FROM research_assessments WHERE case_id=?", (case_id,)).fetchone()[0] >= 2000:
            raise ValueError("Case has reached its 2000 assessment-revision limit")
        db.execute("INSERT INTO research_assessments VALUES(?,?,?,?)", (identifier, case_id, created,
                   store.vault.encode(json.dumps(payload), "assessment:" + identifier)))
    AuditLog(state).append("assessment_recorded", {"case_id": case_id, "assessment_id": identifier, "actor": actor})
    return {"id": identifier, "created_at": created, **payload}


def answers(state, case_id):
    store = CaseStore(state)
    store.get(case_id)
    with store.connect() as db:
        rows = db.execute("SELECT * FROM research_assessments WHERE case_id=? ORDER BY created_at,id", (case_id,)).fetchall()
    return [{"id": row["id"], "created_at": row["created_at"],
             **json.loads(store.vault.decode(row["payload"], "assessment:" + row["id"]))} for row in rows]


def review_case(state, case_id):
    store = CaseStore(state)
    case, reports, rows = store.get(case_id), store.reports(case_id), store.evidence(case_id)
    evidence = {r["finding"].id: {"id": r["finding"].id, "subject": r["finding"].subject.value,
        "relation": r["finding"].relation, "value": r["finding"].object.value,
        "source": r["finding"].source, "url": r["finding"].evidence_url,
        "observed_at": r["finding"].observed_at.isoformat(),
        "timestamp_kind": r["finding"].metadata.get("timestamp_kind", "observation time; publication date not established"),
        "excerpt": str(r["finding"].metadata.get("excerpt", ""))[:2000],
        "confidence": r["finding"].confidence, "review": r["review"]["decision"],
        "markings": {key: r["finding"].metadata[key] for key in
                     ("stix_object_marking_refs", "stix_granular_markings", "misp_attribute", "misp_event")
                     if key in r["finding"].metadata}} for r in rows}
    overlap = defaultdict(list)
    for row in rows:
        f = row["finding"]
        # Only content digests/long literal excerpts establish possible copied-content overlap.
        # An import-file digest groups unrelated records and must never be used here.
        digest = f.metadata.get("content_sha256")
        excerpt = " ".join(str(f.metadata.get("excerpt", "")).split()).casefold()
        key = "content:" + digest if isinstance(digest, str) and len(digest) == 64 else (
            "excerpt:" + hashlib.sha256(excerpt.encode()).hexdigest() if len(excerpt) >= 120 else None)
        if key:
            overlap[key].append(f.id)
    overlaps = [{"evidence_ids": sorted(set(ids)), "basis": key.split(":")[0],
                 "meaning": "Same content or excerpt; independent corroboration is not established"}
                for key, ids in sorted(overlap.items())
                if len({evidence[i]["url"] for i in ids}) > 1]
    latest, revisions = {}, answers(state, case_id)
    for answer in revisions:
        answer["citation_warnings"] = [i for i in answer["supporting"] + answer["counterevidence"]
                                        if i not in evidence or evidence[i]["review"] == "rejected"]
        latest[answer["question"].casefold()] = answer
    questions = {}
    for report in reports:
        plan = report.coverage.get("research_plan", {})
        for item in plan.get("questions", []):
            questions[item["question"].casefold()] = item["question"]
        if plan.get("intent", {}).get("question"):
            question = plan["intent"]["question"]
            questions[question.casefold()] = question
    for key, answer in latest.items():
        questions[key] = answer["question"]
    # Aggregate research reports repeat child run output; unique evidence stays deduplicated.
    summaries = [{"run_id": r.run_id, "summary": outcome_summary(r), "created_at": r.created_at.isoformat(),
                  "gaps": r.coverage.get("research_plan", {}).get("gaps", [])} for r in reports]
    from .review_ledger import current_entries
    annotations = current_entries(state, case_id)
    return {"schema_version": "research-assessment-v1", "case": case, "evidence": evidence,
            "review_annotations": annotations,
            "questions": [{"question": question, "status": latest[key]["status"] if key in latest else "open"}
                          for key, question in questions.items()],
            "assessments": list(latest.values()), "revision_count": len(revisions),
            "marking_definitions": [definition for report in reports for definition in report.stix_marking_definitions],
            "possible_source_overlap": overlaps,
            "timeline": sorted(evidence.values(), key=lambda e: (e["observed_at"], e["id"])),
            "runs": summaries, "method": "Deterministic case review with analyst-authored assessments. No AI or provider requests. "
            "Source counts do not measure independence; observation dates are not necessarily publication dates."}


def assessment_markdown(review):
    import html
    import re

    def clean(value):
        return re.sub(r"([\\`*_{}\[\]()#!|])", r"\\\1", html.escape(str(value).replace("\n", " ")))

    lines = ["# Research assessment", "", clean(review["case"]["title"]), "", review["method"], "",
             f"{len(review['evidence'])} unique evidence records · {review['revision_count']} assessment revisions", "",
             "## Research questions", ""]
    lines.extend(f"- {clean(q['status'])}: {clean(q['question'])}" for q in review["questions"])
    if not review["questions"]:
        lines.append("No research questions recorded. Add a question and assess its supporting evidence.")
    lines += ["", "## Analyst assessments", ""]
    for answer in review["assessments"]:
        lines += ["### " + clean(answer["question"]), "", clean(answer["assessment"]),
                  "Status: " + clean(answer["status"]) + " (analyst assessment)",
                  "Supporting citations: " + (", ".join(answer["supporting"]) or "None"),
                  "Counterevidence citations: " + (", ".join(answer["counterevidence"]) or "None"),
                  "Recorded: " + clean(answer["created_at"]), ""]
        if answer["citation_warnings"]:
            lines.append("REVIEW REQUIRED: cited evidence was subsequently rejected or is unavailable: " + ", ".join(answer["citation_warnings"]))
    lines += ["", "## Review notebook and competing explanations", ""]
    for entry in review.get("review_annotations", []):
        lines += ["- " + clean(entry["kind"]) + ": " + clean(entry["text"]),
                  "  Citations: " + ", ".join(entry["evidence_ids"]),
                  "  Analyst: " + clean(entry["actor"]) + " · Source reliability: " + clean(entry["reliability"])]
    lines += ["", "## Coverage and limitations", ""]
    for run in review["runs"]:
        lines.append("- " + clean(run["summary"]))
        lines.extend("  - " + clean(gap) for gap in run["gaps"])
    lines += ["", "## Possible copied-source overlap", ""]
    lines.extend("- " + ", ".join(group["evidence_ids"]) + ": " + group["meaning"] for group in review["possible_source_overlap"])
    if not review["possible_source_overlap"]:
        lines.append("No matching content hashes or long identical excerpts detected. Independence remains unverified.")
    lines += ["", "## Evidence and observation timeline", ""]
    for item in review["timeline"]:
        lines += [f"- [{item['id']}] {clean(item['subject'])} — {clean(item['relation'])} — {clean(item['value'])}",
                  f"  Source: {clean(item['source'])} · {clean(item['url'])}",
                  f"  Observed: {clean(item['observed_at'])} · {clean(item['timestamp_kind'])} · {item['review']}"]
        if item["excerpt"]:
            lines.append("  Excerpt: " + clean(item["excerpt"]))
        if item["markings"]:
            lines.append("  Handling restrictions: " + clean(json.dumps(item["markings"], ensure_ascii=False)))
    if review["marking_definitions"]:
        lines += ["", "## Handling definitions", "", clean(json.dumps(review["marking_definitions"], ensure_ascii=False))]
    return "\n".join(lines) + "\n"
