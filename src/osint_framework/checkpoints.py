"""Encrypted, job-scoped recovery. A resumed job retains its original HTTP budget."""

import base64
import hashlib
import json

from .core.cases import CaseStore
from .core.http import CapturedBytes, SourceSkipped
from .core.schema import ModuleResult, QueryContext, utcnow


class CollectionCheckpoint:
    def __init__(self, state, case_id, job_id, context, sources, *, lease=None):
        self.store = CaseStore(state)
        self.store.get(case_id)
        self.id, self.case_id = job_id, case_id
        self.lease = lease
        self.limit = context.max_requests
        signature = {"context": context.model_dump(mode="json"), "sources": sorted(sources), "contract": 1}
        with self.store.connect() as db:
            row = db.execute("SELECT case_id,payload FROM collection_checkpoints WHERE id=?", (job_id,)).fetchone()
        if row:
            if row["case_id"] != case_id:
                raise ValueError("Checkpoint belongs to another case")
            self.data = json.loads(self.store.vault.decode(row["payload"], "checkpoint:" + job_id))
            # Apply new schema defaults to older checkpoints without changing their original scope.
            self.data["signature"]["context"] = QueryContext.model_validate(self.data["signature"]["context"]).model_dump(mode="json")
            if self.data["signature"] != signature:
                raise ValueError("Checkpoint scope changed; create a new reviewed job")
        else:
            self.data = {"signature": signature, "requests": 0, "results": {}, "pages": {}}
            self._save()

    def _save(self):
        raw = json.dumps(self.data)
        if len(raw.encode()) > 64_000_000:
            raise ValueError("Job recovery state exceeds its 64 MB limit")
        payload = self.store.vault.encode(raw, "checkpoint:" + self.id)
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if self.lease is not None and not db.execute(
                "SELECT 1 FROM jobs WHERE id=? AND lease=? AND status='running' AND cancelled=0",
                (self.id, self.lease),
            ).fetchone():
                raise ValueError("Checkpoint worker lease is no longer active")
            db.execute("INSERT INTO collection_checkpoints VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                       "updated_at=excluded.updated_at,payload=excluded.payload",
                       (self.id, self.case_id, utcnow().isoformat(), payload))

    def reserve_request(self):
        # Persist before sending: uncertain requests still consume budget after a crash.
        if self.data["requests"] >= self.limit:
            raise SourceSkipped("Original job HTTP budget exhausted; create a new reviewed job")
        self.data["requests"] += 1
        self._save()

    def result(self, source):
        result = self.data["results"].get(source)
        return ModuleResult.model_validate(result) if result else None

    def save_result(self, result):
        if result.status in {"ok", "empty"}:
            self.data["results"][result.module] = result.model_dump(mode="json")
            self._save()

    def save_artifact(self, artifact):
        artifacts = self.data.setdefault("artifacts", [])
        if not any(a["url"] == artifact["url"] and a["sha256"] == artifact["sha256"] for a in artifacts):
            if len(artifacts) >= 400:
                raise ValueError("Recovery artifact limit reached")
            artifacts.append(artifact)
            self._save()

    @staticmethod
    def key(key):
        return hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()

    def page(self, key):
        record = self.data["pages"].get(self.key(key))
        if record is None:
            return False, None
        raw = base64.b64decode(record["body"], validate=True) if record["body"] is not None else None
        if hashlib.sha256(raw or b"").hexdigest() != record["sha256"]:
            raise ValueError("Checkpoint page digest failed")
        return True, CapturedBytes(raw, record.get("capture")) if raw is not None else None

    def save_page(self, key, raw):
        pages = self.data["pages"]
        encoded = base64.b64encode(raw).decode() if raw is not None else None
        # Bounded persisted cache; evicted requests may need fetching again within remaining budget.
        while pages and (len(pages) >= 64 or sum(len(p["body"] or "") for p in pages.values()) + len(encoded or "") > 11_000_000):
            pages.pop(next(iter(pages)))
        capture = getattr(raw, "capture", {})
        pages[self.key(key)] = {"body": encoded, "sha256": hashlib.sha256(raw or b"").hexdigest(), "url": key[0],
                               "captured_at": capture.get("captured_at", utcnow().isoformat()), "capture": capture}
        self._save()
