"""Explicit case retention planning and database deletion for local administrators."""

from datetime import datetime, timedelta, timezone

from .core.audit import AuditLog
from .core.schema import utcnow
from .team import TeamStore


def set_case_hold(state, case_id, active, reason, *, actor="local"):
    if type(active) is not bool or not 8 <= len(reason.strip()) <= 2000:
        raise ValueError("Hold changes require a boolean and an 8–2000-character reason")
    store = TeamStore(state)
    store.get(case_id)
    timestamp = utcnow().isoformat()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""INSERT INTO case_holds VALUES(?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET
            active=excluded.active,reason=excluded.reason,updated_at=excluded.updated_at,actor=excluded.actor""",
            (case_id, int(active), store.vault.encode(reason.strip(), "hold:" + case_id), timestamp, actor))
    AuditLog(state).append("case_hold_changed", {"case_id": case_id, "active": active, "actor": actor})
    return {"case_id": case_id, "active": active, "reason": reason.strip(), "updated_at": timestamp, "actor": actor}


def retention_plan(state, days):
    if type(days) is not int or not 1 <= days <= 36500:
        raise ValueError("Retention days must be between 1 and 36500")
    store = TeamStore(state)
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    with store.connect() as db:
        rows = db.execute("""SELECT cases.id,cases.created_at,
            (SELECT MAX(saved_at) FROM reports WHERE case_id=cases.id) AS latest,
            (SELECT MAX(created_at) FROM notes WHERE case_id=cases.id) AS note_at,
            (SELECT MAX(created_at) FROM reviews WHERE case_id=cases.id) AS review_at,
            (SELECT MAX(created_at) FROM research_assessments WHERE case_id=cases.id) AS assessment_at,
            (SELECT MAX(updated_at) FROM collection_checkpoints WHERE case_id=cases.id) AS checkpoint_at,
            (SELECT MAX(created_at) FROM research_reviews WHERE case_id=cases.id) AS research_review_at,
            (SELECT active FROM case_holds WHERE case_id=cases.id) AS held,
            (SELECT updated_at FROM case_holds WHERE case_id=cases.id) AS hold_at
            FROM cases""").fetchall()
    eligible, held = [], []
    for row in rows:
        last = max((value for value in (row["latest"], row["created_at"], row["note_at"], row["review_at"], row["hold_at"], row["assessment_at"], row["checkpoint_at"], row["research_review_at"]) if value),
                   key=datetime.fromisoformat)
        if row["held"]:
            held.append(row["id"])
        elif datetime.fromisoformat(last) < cutoff:
            eligible.append({"case_id": row["id"], "last_activity_at": last,
                             "last_saved_at": row["latest"] or row["created_at"]})
    return {"older_than_days": days, "candidates": eligible, "held_cases_excluded": held,
            "note": "Read-only plan includes report, note, review and hold activity. Exported files and backups require separate retention."}


def delete_case_records(state, case_id, confirmation):
    if confirmation != case_id:
        raise ValueError("Supply the exact case ID again with --confirm-case-id")
    store = TeamStore(state)
    store.get(case_id)
    from .case_plans import CasePlans
    from .followups import Followups
    CasePlans(state)
    Followups(state)
    audit = AuditLog(state)
    audit.append("case_deletion_requested", {"case_id": case_id})
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        hold = db.execute("SELECT active FROM case_holds WHERE case_id=?", (case_id,)).fetchone()
        if hold and hold[0]:
            raise ValueError("Case is on hold; record a reviewed hold release before deletion")
        if db.execute("SELECT 1 FROM jobs WHERE case_id=? AND status IN ('running','queued')", (case_id,)).fetchone():
            raise ValueError("Cancel queued jobs and wait for active workers before deleting this case")
        for table in ("research_reviews", "collection_checkpoints", "research_assessments", "case_plans", "followups", "case_holds", "jobs", "case_access", "reviews", "notes", "reports"):
            db.execute(f"DELETE FROM {table} WHERE case_id=?", (case_id,))
        db.execute("DELETE FROM cases WHERE id=?", (case_id,))
    audit.append("case_records_deleted", {"case_id": case_id})
    return {"deleted_case_id": case_id, "note": "Database records deleted. Original files, exported reports, audit records, database free pages and backups remain; this is not secure erasure."}
