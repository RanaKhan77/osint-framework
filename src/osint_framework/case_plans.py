"""Reviewable multi-identifier plans with finite budgets and atomic queue submission."""

import json
import time
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .core.audit import AuditLog
from .jobs import JobStore
from .research import source_plan
from .workflow import make_context


class SeedInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=2048)
    type: Literal["auto", "phone", "email", "username", "domain", "ip", "url", "name"] = "auto"
    region: str | None = Field(default=None, min_length=2, max_length=2)


class CasePlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seeds: list[SeedInput] = Field(min_length=1, max_length=10)
    purpose: str = Field(min_length=8, max_length=500)
    authorized: Literal[True]
    max_requests: int = Field(default=100, ge=1, le=200, strict=True)


def preview_plan(request, *, state=None, allowed_sources=None):
    request = CasePlanInput.model_validate(request)
    if request.max_requests < len(request.seeds):
        raise ValueError("Allocate at least one request per seed")
    entries, seen = [], set()
    base, remainder = divmod(request.max_requests, len(request.seeds))
    for i, seed in enumerate(request.seeds):
        context = make_context(seed.query, seed.type, request.purpose, request.authorized,
                               region=seed.region, max_requests=base + (i < remainder))
        if context.entity.id in seen:
            raise ValueError("Duplicate normalized seed; list each identifier once")
        seen.add(context.entity.id)
        sources = source_plan(context, profile="quick", state=state)
        for row in sources:
            if allowed_sources is not None and row["source"] not in allowed_sources:
                row.update(selected=False, reason="Outside this server's source allowlist")
        selected = [r["source"] for r in sources if r["selected"]]
        entries.append({"context": context.model_dump(mode="json"), "sources": selected,
                        "coverage": sources, "status": "ready" if selected else "local_import_needed"})
    return {"schema_version": "case-plan-v1", "request": request.model_dump(mode="json"),
            "entries": entries, "http_budget": request.max_requests,
            "allocated_http_budget": sum(e["context"]["max_requests"] for e in entries if e["sources"]),
            "notes": ["No provider requests were made while planning.",
                      "No-key sources only. Empty or unavailable results do not establish absence.",
                      "These are user-supplied case seeds; they are not assumed to belong to the same person.",
                      "Names and unsupported social URLs may need a local import. No automatic person expansion."]}


def format_plan(plan, *, status="preview", job_ids=()):
    """Readable desktop review; CLI/API retain the complete structured contract."""
    lines = [f"Status: {status} · {len(plan['entries'])} identifiers",
             f"Total HTTP budget: {plan['http_budget']} · allocated to ready queries: {plan['allocated_http_budget']}",
             "Purpose: " + plan["request"]["purpose"], ""]
    for entry in plan["entries"]:
        context = entry["context"]
        lines += [f"{context['input_type'].upper()}: {context['query']}",
                  f"  Request limit: {context['max_requests']} · {entry['status'].replace('_', ' ')}",
                  "  Selected: " + (", ".join(entry["sources"]) or "None — use an approved local import")]
        for row in entry["coverage"]:
            if not row["selected"]:
                lines.append(f"  Not selected: {row['source']} — {row['reason']}")
        lines.append("")
    if job_ids:
        lines += [f"Queued jobs: {len(job_ids)}", *job_ids, ""]
    lines += plan["notes"]
    return "\n".join(lines)


class CasePlans(JobStore):
    def __init__(self, state):
        super().__init__(state)
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS case_plans (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
                    created REAL NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL,
                    job_ids TEXT NOT NULL, actor TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS plans_by_case ON case_plans(case_id,created);
            """)

    def create_plan(self, case_id, request, *, actor="local", allowed_sources=None):
        self.get(case_id)
        plan = preview_plan(request, state=self.directory, allowed_sources=allowed_sources)
        identifier = str(uuid.uuid4())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM case_plans WHERE case_id=?", (case_id,)).fetchone()[0] >= 100:
                raise ValueError("Case has reached its 100-plan limit")
            db.execute("INSERT INTO case_plans VALUES(?,?,?,?,?,?,?)",
                (identifier, case_id, time.time(), "draft", self.vault.encode(json.dumps(plan), "plan:" + identifier), "[]", actor))
        AuditLog(self.directory).append("case_plan_created", {"case_id": case_id, "plan_id": identifier, "actor": actor})
        return self.plan(case_id, identifier)

    def plan(self, case_id, identifier):
        self.get(case_id)
        with self.connect() as db:
            row = db.execute("SELECT * FROM case_plans WHERE id=? AND case_id=?", (identifier, case_id)).fetchone()
        if not row:
            raise ValueError("Plan does not exist in this case")
        result = dict(row)
        result["plan"] = json.loads(self.vault.decode(result.pop("payload"), "plan:" + identifier))
        result["job_ids"] = json.loads(result["job_ids"])
        return result

    def list_plans(self, case_id):
        self.get(case_id)
        with self.connect() as db:
            rows = db.execute("SELECT id FROM case_plans WHERE case_id=? ORDER BY created DESC LIMIT 100", (case_id,)).fetchall()
        return [self.plan(case_id, row[0]) for row in rows]

    def queue_plan(self, case_id, identifier, *, actor="local", allowed_sources=None):
        if not AuditLog(self.directory).consented():
            raise ValueError("Accept the policy with osint init before queueing")
        saved = self.plan(case_id, identifier)
        current = preview_plan(saved["plan"]["request"], state=self.directory, allowed_sources=allowed_sources)
        ready = {(e["context"]["input_type"], e["context"]["query"]): set(e["sources"]) for e in current["entries"]}
        jobs = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            status = db.execute("SELECT status FROM case_plans WHERE id=? AND case_id=?", (identifier, case_id)).fetchone()
            if not status:
                raise ValueError("Plan no longer exists")
            if status[0] == "queued":
                return self.plan(case_id, identifier)  # Idempotent, even after worker completion.
            for entry in saved["plan"]["entries"]:
                context, sources = entry["context"], entry["sources"]
                if set(sources) - ready[(context["input_type"], context["query"])]:
                    raise ValueError("Source readiness changed; create and review a new plan")
                if sources:
                    jobs.append(self.enqueue(case_id, context, sources, actor=actor, _db=db))
            if not jobs:
                raise ValueError("This plan needs local imports; no collection jobs are ready")
            db.execute("UPDATE case_plans SET status='queued',job_ids=? WHERE id=?", (json.dumps(jobs), identifier))
        AuditLog(self.directory).append("case_plan_queued", {"case_id": case_id, "plan_id": identifier,
                                                            "actor": actor, "job_ids": jobs})
        return self.plan(case_id, identifier)
