"""Evidence-linked proposals. Each outbound follow-up requires an explicit approval."""

import hashlib
import json

from .core.audit import AuditLog
from .core.schema import Entity, QueryContext, utcnow
from .jobs import JobStore
from .research import source_plan


class Followups(JobStore):
    def __init__(self, state):
        super().__init__(state)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS followups (
                id TEXT PRIMARY KEY,case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,finding_id TEXT NOT NULL,
                payload TEXT NOT NULL,status TEXT NOT NULL,job_id TEXT,reviewed_by TEXT,reason TEXT,created_at TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS followup_case ON followups(case_id,status)")

    def propose(self, case_id):
        rows = self.evidence(case_id)
        visited = {report.context.entity.id for report in self.iter_reports(case_id)}
        existing = self.list_proposals(case_id)
        known = {row["id"] for row in existing}
        created = 0
        for row in rows:
            finding = row["finding"]
            if row["review"]["decision"] == "rejected" or finding.metadata.get("stix_object_marking_refs") or finding.metadata.get("stix_granular_markings") or "misp_attribute" in finding.metadata:
                continue
            kind = "url" if finding.object.kind == "profile" else finding.object.kind
            if kind not in {"domain", "ip", "email", "phone", "username", "url", "name"}:
                continue
            entity = Entity(kind=kind, value=finding.object.value)
            if entity.id in visited:
                continue
            identifier = hashlib.sha256((case_id + "\0" + entity.id).encode()).hexdigest()[:24]
            if identifier in known:
                continue
            if len(existing) + created >= 500:
                break
            payload = {"entity": entity.model_dump(), "parent_subject": finding.subject.model_dump(),
                       "source": finding.source, "relation": finding.relation, "evidence_url": finding.evidence_url,
                       "confidence": finding.confidence, "identity_verified": False}
            with self.connect() as db:
                db.execute("INSERT OR IGNORE INTO followups VALUES(?,?,?,?,?,?,?,?,?)",
                    (identifier, case_id, finding.id, self.vault.encode(json.dumps(payload), "followup:" + identifier),
                     "pending", None, None, None, utcnow().isoformat()))
            created += 1
            known.add(identifier)
        return self.list_proposals(case_id)

    def list_proposals(self, case_id):
        self.get(case_id)
        with self.connect() as db:
            rows = [dict(row) for row in db.execute("SELECT * FROM followups WHERE case_id=? ORDER BY created_at,id LIMIT 500", (case_id,))]
        for row in rows:
            row["payload"] = json.loads(self.vault.decode(row["payload"], "followup:" + row["id"]))
            if row["reason"]:
                row["reason"] = self.vault.decode(row["reason"], "followup-reason:" + row["id"])
        return rows

    def decide(self, case_id, identifier, *, approve, reason, actor="local", allowed_sources=None):
        if len(reason.strip()) < 8 or len(reason) > 500:
            raise ValueError("Provide an approval/rejection reason of 8–500 characters")
        row = next((row for row in self.list_proposals(case_id) if row["id"] == identifier), None)
        if not row or row["status"] != "pending":
            raise ValueError("Select a pending follow-up in this case")
        sources, context = [], None
        if approve:
            evidence = self.evidence(case_id, predicate=lambda f: f.id == row["finding_id"], limit=1)
            if not evidence or evidence[0]["review"]["decision"] == "rejected":
                raise ValueError("The supporting evidence is missing or rejected")
            metadata = evidence[0]["finding"].metadata
            if metadata.get("stix_object_marking_refs") or metadata.get("stix_granular_markings") or "misp_attribute" in metadata:
                raise ValueError("Restricted evidence requires a separately reviewed sharing workflow")
            target = row["payload"]["entity"]
            context = QueryContext(query=target["value"], input_type=target["kind"], purpose=reason, authorized=True, max_requests=30)
            sources = [r["source"] for r in source_plan(context, profile="quick", state=self.directory) if r["selected"]]
            if allowed_sources is not None:
                sources = [name for name in sources if name in allowed_sources]
            if not sources:
                raise ValueError("No compatible no-key sources are ready; use manual collection with explicit source setup")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT status FROM followups WHERE id=? AND case_id=?", (identifier, case_id)).fetchone()[0] != "pending":
                raise ValueError("Follow-up was already reviewed")
            job = self.enqueue(case_id, context, sources, actor=actor, _db=db) if approve else None
            db.execute("UPDATE followups SET status=?,job_id=?,reviewed_by=?,reason=? WHERE id=?",
                ("queued" if approve else "rejected", job, actor, self.vault.encode(reason, "followup-reason:" + identifier), identifier))
        AuditLog(self.directory).append("followup_reviewed", {"case_id": case_id, "followup_id": identifier,
            "finding_id": row["finding_id"], "actor": actor, "approved": approve, "job_id": job})
        return {"followup_id": identifier, "status": "queued" if approve else "rejected", "job_id": job}
