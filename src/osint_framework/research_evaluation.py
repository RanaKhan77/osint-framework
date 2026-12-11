"""Labelled research checks with explicit misses; fixtures are not a field accuracy study."""

import hashlib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .analysis import same_collection_scope
from .assistant import validate_reply
from .core.schema import QueryContext
from .organization_review import candidate_pairs


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=300)
    lei: str = Field(default="", max_length=30)
    jurisdiction: str = Field(default="", max_length=100)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)


class EvaluationCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=100)
    kind: Literal["organization", "quotation", "scope"]
    records: list[Record] = Field(default_factory=list, max_length=100)
    expected_pairs: list[tuple[str, str]] = Field(default_factory=list, max_length=500)
    excerpt: str = Field(default="", max_length=1500)
    quote: str = Field(default="", max_length=1500)
    citation: str = Field(default="known", max_length=100)
    expected_valid: bool = True
    before: dict = Field(default_factory=dict)
    after: dict = Field(default_factory=dict)

    @model_validator(mode="after")
    def identifiers(self):
        ids = [record.id for record in self.records]
        if len(ids) != len(set(ids)) or any(a == b or a not in ids or b not in ids for a, b in self.expected_pairs):
            raise ValueError("Organization labels must reference distinct, unique record IDs")
        return self


class EvaluationDataset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["osint-research-evaluation-v1"]
    name: str = Field(min_length=1, max_length=200)
    provenance: str = Field(min_length=8, max_length=1000)
    cases: list[EvaluationCase] = Field(min_length=1, max_length=500)


def evaluate_research(dataset=None):
    path = Path(dataset) if dataset else Path(__file__).parent / "data" / "research-evaluation-v1.json"
    with path.open("rb") as stream:
        raw = stream.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Research evaluation manifest exceeds 2 MB")
    data = EvaluationDataset.model_validate_json(raw)
    if len({c.id for c in data.cases}) != len(data.cases):
        raise ValueError("Evaluation case IDs must be unique")
    outcomes = []
    for case in data.cases:
        if case.kind == "organization":
            candidates = candidate_pairs([r.model_dump() for r in case.records])
            predicted = {tuple(sorted(c["entity_ids"])) for c in candidates if not c["conflicting_fields"]}
            expected = {tuple(sorted(pair)) for pair in case.expected_pairs}
            tp, fp, fn = len(predicted & expected), len(predicted - expected), len(expected - predicted)
            outcomes.append({"id": case.id, "kind": case.kind, "tp": tp, "fp": fp, "fn": fn,
                             "passed": fp == fn == 0, "flagged_conflicts": sum(bool(c["conflicting_fields"]) for c in candidates)})
        else:
            if case.kind == "quotation":
                try:
                    validate_reply({"selections": [{"evidence_id": case.citation, "quote": case.quote}], "next_step": "review_original"},
                                   {"evidence": [{"id": "known", "excerpt": case.excerpt}]})
                    valid = True
                except ValueError:
                    valid = False
            else:
                base = dict(query="example.org", input_type="domain", purpose="Synthetic labelled comparison", authorized=True)
                valid = same_collection_scope(QueryContext.model_validate(base | case.before), QueryContext.model_validate(base | case.after))
            outcomes.append({"id": case.id, "kind": case.kind, "observed_valid": valid,
                             "expected_valid": case.expected_valid, "passed": valid == case.expected_valid})
    org = [row for row in outcomes if row["kind"] == "organization"]
    tp, fp, fn = (sum(row[key] for row in org) for key in ("tp", "fp", "fn"))
    return {"dataset": data.name, "dataset_sha256": hashlib.sha256(raw).hexdigest(), "provenance": data.provenance,
            "passed": all(r["passed"] for r in outcomes), "cases": outcomes,
            "organization_candidate_metrics": {"tp": tp, "fp": fp, "fn": fn,
                "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None},
            "scope": "Labelled development fixtures or the supplied dataset. Candidate review, literal citations and scope comparison only; no real-person resolution, semantic entailment, global recall or independent professional acceptance measured."}
