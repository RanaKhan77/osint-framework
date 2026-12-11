"""Versioned analyst annotations. Merge groups change presentation, never original facts."""

import json
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .core.audit import AuditLog
from .core.cases import CaseStore
from .core.schema import utcnow


class ReviewEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["notebook", "source_annotation", "contradiction", "merge", "temporal", "peer_review", "geographic"]
    text: str = Field(min_length=8, max_length=5000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    entity_ids: list[str] = Field(default_factory=list, max_length=20)
    reliability: Literal["unassessed", "reliable", "mixed", "unreliable"] = "unassessed"
    event_at: datetime | None = None
    latitude: float | None = Field(default=None, ge=-90, le=90)
    longitude: float | None = Field(default=None, ge=-180, le=180)
    supersedes: str | None = None
    active: bool = True

    @model_validator(mode="after")
    def check(self):
        if len(self.text.strip()) < 8:
            raise ValueError("Provide a meaningful annotation")
        if self.kind != "notebook" and not self.evidence_ids:
            raise ValueError("This review needs case-local evidence citations")
        if self.kind == "contradiction" and len(set(self.evidence_ids)) < 2:
            raise ValueError("A contradiction needs at least two cited observations")
        if self.kind == "merge" and len(set(self.entity_ids)) < 2:
            raise ValueError("Select at least two entities for a reversible display group")
        if self.kind == "temporal" and (self.event_at is None or self.event_at.tzinfo is None):
            raise ValueError("Temporal claims require an explicit timezone-aware event date")
        if self.kind == "geographic" and (self.latitude is None or self.longitude is None):
            raise ValueError("Geographic annotations need analyst-supplied coordinates")
        if not self.active and not self.supersedes:
            raise ValueError("Reversals must reference the prior annotation")
        return self


def entries(state, case_id):
    store = CaseStore(state)
    store.get(case_id)
    with store.connect() as db:
        rows = db.execute("SELECT * FROM research_reviews WHERE case_id=? ORDER BY created_at,id", (case_id,)).fetchall()
    return [{"id": r["id"], "created_at": r["created_at"], **json.loads(store.vault.decode(r["payload"], "research-review:" + r["id"]))} for r in rows]


def current_entries(state, case_id):
    history = entries(state, case_id)
    superseded = {r["supersedes"] for r in history if r["supersedes"]}
    return [r for r in history if r["id"] not in superseded and r["active"]]


def record_entry(state, case_id, entry, *, actor="local"):
    entry = ReviewEntry.model_validate(entry)
    store = CaseStore(state)
    rows = store.evidence(case_id)
    evidence = {r["finding"].id: r for r in rows}
    if set(entry.evidence_ids) - evidence.keys():
        raise ValueError("Review citations must belong to the selected case")
    if entry.active and any(evidence[i]["review"]["decision"] == "rejected" for i in entry.evidence_ids):
        raise ValueError("Rejected evidence cannot support a new active review")
    entities = {e.id: e for r in rows for e in (r["finding"].subject, r["finding"].object)}
    if set(entry.entity_ids) - entities.keys():
        raise ValueError("Entity IDs must belong to this case")
    # Display grouping is for documents, organizations and infrastructure, not person resolution.
    if entry.kind == "merge" and any(entities[i].kind not in {"organization", "domain", "url", "record"} for i in entry.entity_ids):
        raise ValueError("Display groups support organizations, domains, URLs and records only")
    if entry.kind == "merge":
        cited_entities = {e.id for i in entry.evidence_ids for e in (evidence[i]["finding"].subject, evidence[i]["finding"].object)}
        if set(entry.entity_ids) - cited_entities:
            raise ValueError("Group citations must mention every grouped entity")
    if entry.kind == "geographic" and any(evidence[i]["finding"].subject.kind not in {"organization", "domain", "url", "record"} for i in entry.evidence_ids):
        raise ValueError("Geographic context supports cited organizations, domains, documents and records")
    prior = entries(state, case_id)
    if entry.supersedes:
        previous = next((r for r in prior if r["id"] == entry.supersedes), None)
        if not previous or previous["kind"] != entry.kind:
            raise ValueError("Revision must reference a same-kind entry in this case")
    identifier, now = str(uuid.uuid4()), utcnow().isoformat()
    payload = {**entry.model_dump(mode="json"), "actor": actor, "interpretation": "Analyst annotation; not an automatically verified fact"}
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT COUNT(*) FROM research_reviews WHERE case_id=?", (case_id,)).fetchone()[0] >= 2000:
            raise ValueError("Case review limit reached")
        if entry.supersedes:
            # Encrypted payloads cannot be filtered in SQL. Recheck while holding the writer lock.
            stored = db.execute("SELECT id,payload FROM research_reviews WHERE case_id=?", (case_id,)).fetchall()
            if any(json.loads(store.vault.decode(r["payload"], "research-review:" + r["id"])).get("supersedes") == entry.supersedes for r in stored):
                raise ValueError("Entry was already revised; refresh the review history")
        db.execute("INSERT INTO research_reviews VALUES(?,?,?,?)", (identifier, case_id, now,
                   store.vault.encode(json.dumps(payload), "research-review:" + identifier)))
    AuditLog(state).append("research_review_recorded", {"case_id": case_id, "entry_id": identifier, "actor": actor, "kind": entry.kind})
    return {"id": identifier, "created_at": now, **payload}


def review_graph(state, case_id):
    from .assessment import review_case
    review = review_case(state, case_id)
    annotations = current_entries(state, case_id)
    observations = review["evidence"]
    return {"observations": observations, "claims": [{"id": i, "relation": r["relation"], "citation": i} for i, r in observations.items()],
            "assessments": review["assessments"], "annotations": annotations,
            "contradictions": [r for r in annotations if r["kind"] == "contradiction"],
            "display_groups": [r for r in annotations if r["kind"] == "merge"],
            "events": sorted([r for r in annotations if r["kind"] == "temporal"], key=lambda r: datetime.fromisoformat(r["event_at"])),
            "source_dependency_candidates": review["possible_source_overlap"],
            "citation_warnings": sorted({i for r in annotations for i in r["evidence_ids"] if i not in observations or observations[i]["review"] == "rejected"}),
            "meaning": "Original entities and observations are immutable. Groups, contradictions, dates and reliability are analyst judgements."}


def geographic_context(state, case_id):
    return {"type": "FeatureCollection", "features": [
        {"type": "Feature", "geometry": {"type": "Point", "coordinates": [r["longitude"], r["latitude"]]},
         "properties": {"annotation_id": r["id"], "note": r["text"], "citations": r["evidence_ids"],
                        "meaning": "Analyst-supplied geographic context, not inferred or tracked location"}}
        for r in current_entries(state, case_id) if r["kind"] == "geographic"]}
