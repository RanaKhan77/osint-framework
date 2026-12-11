import json

import pytest

from osint_framework.backup import backup_workspace, restore_workspace, verify_backup
from osint_framework.case_plans import CasePlans
from osint_framework.core.audit import AuditLog
from osint_framework.core.schema import QueryContext
from osint_framework.maintenance import delete_case_records, set_case_hold


def setup_state(path):
    AuditLog(path).accept_policy()
    store = CasePlans(path)
    case = store.create("Synthetic recovery case")
    store.note(case, "Preserve this recovery note")
    context = QueryContext(query="+12025550123", input_type="phone", purpose="Synthetic recovery test", authorized=True)
    job = store.enqueue(case, context, ["phone_local"])
    set_case_hold(path, case, True, "Retain synthetic recovery evidence")
    return store, case, job


@pytest.mark.parametrize("encrypted", [False, True])
def test_backup_restore_keeps_evidence_holds_audit_and_cancels_pending_jobs(tmp_path, monkeypatch, encrypted):
    state, backup, restored = (tmp_path / name for name in ("state", "backup", "restored"))
    if encrypted:
        pytest.importorskip("cryptography")
        from osint_framework.core.vault import Vault
        password = "Synthetic recovery password"
        Vault.initialize(state, password)
        monkeypatch.setenv("OSINT_VAULT_PASSPHRASE", password)
    original, case, job = setup_state(state)
    assert backup_workspace(state, backup)["verified"]
    assert verify_backup(backup)["verified"]
    assert restore_workspace(backup, restored)["restored"]
    store = CasePlans(restored)
    assert store.get(case)["title"] == "Synthetic recovery case"
    assert store.history(case)["notes"][0]["text"] == "Preserve this recovery note"
    assert store.job(job)["status"] == "cancelled"
    assert original.job(job)["status"] == "queued"
    assert AuditLog(restored).verify()[0]
    with pytest.raises(ValueError, match="on hold"):
        delete_case_records(restored, case, case)
    with pytest.raises(ValueError, match="existing workspaces"):
        restore_workspace(backup, state)
    if encrypted:
        assert b"Preserve this recovery note" not in (backup / "cases.sqlite3").read_bytes()


def test_backup_rejects_running_workers_and_external_databases(tmp_path, monkeypatch):
    store, _, _ = setup_state(tmp_path / "state")
    store.claim()
    with pytest.raises(ValueError, match="Stop workers"):
        backup_workspace(store.directory, tmp_path / "backup")
    assert not (tmp_path / "backup").exists()
    monkeypatch.setenv("OSINT_DATABASE_URL", "postgresql://example.invalid/database")
    with pytest.raises(ValueError, match="PostgreSQL"):
        backup_workspace(store.directory, tmp_path / "backup")


def test_backup_tamper_and_traversal_are_rejected(tmp_path):
    store, _, _ = setup_state(tmp_path / "state")
    backup = tmp_path / "backup"
    backup_workspace(store.directory, backup)
    manifest_path = backup / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["files"]["../escaped.sqlite3"] = manifest["files"]["cases.sqlite3"]
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="filename"):
        restore_workspace(backup, tmp_path / "restore")
    assert not (tmp_path / "restore").exists()
    del manifest["files"]["../escaped.sqlite3"]
    manifest_path.write_text(json.dumps(manifest))
    with (backup / "cases.sqlite3").open("ab") as stream:
        stream.write(b"tampered")
    with pytest.raises(ValueError, match="mismatch"):
        verify_backup(backup)
