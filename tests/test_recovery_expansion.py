import hashlib
import json

import pytest
from test_archive_media_runtime import capture_report

from osint_framework.backup import backup_workspace, restore_workspace, verify_backup
from osint_framework.core.cases import CaseStore
from osint_framework.core.vault import Vault
from osint_framework.evidence import artifact_bytes


@pytest.mark.parametrize("encrypted", [False, True])
def test_recovery_preserves_report_hashes_and_captured_bytes_without_original_paths(tmp_path, monkeypatch, encrypted):
    state, restored, backup = [tmp_path / name for name in ("state", "restored", "backup")]
    if encrypted:
        pytest.importorskip("cryptography")
        password = "Synthetic recovery passphrase"
        Vault.initialize(state, password)
        monkeypatch.setenv("OSINT_VAULT_PASSPHRASE", password)
    store = CaseStore(state)
    case = store.create("Synthetic complete recovery")
    report = capture_report(tmp_path)
    artifact = report.artifacts[0]
    source = tmp_path / "capture.bin"
    content = source.read_bytes()
    if encrypted:
        source.unlink()
        store.vault.write_bytes(source, content)
        artifact["encrypted"] = True
    store.add(case, report)
    expected_report_hash = store.report_summaries(case)["reports"][0]["sha256"]
    assert backup_workspace(state, backup, evidence_root=tmp_path)["artifacts_included"]
    source.rename(tmp_path / "unavailable-original.bin")
    result = restore_workspace(backup, restored)
    recovered = CaseStore(restored)
    recovered_report = recovered.reports(case)[0]
    assert recovered.report_summaries(case)["reports"][0]["sha256"] == expected_report_hash
    assert recovered_report.artifacts[0]["path"] == artifact["path"]
    assert artifact_bytes(recovered_report.artifacts[0], recovered.vault, result["evidence_root"]) == content
    with pytest.raises(ValueError, match="outside"):
        artifact_bytes(artifact, recovered.vault, tmp_path / "unrelated")
    # A recovered workspace can itself be backed up without changing immutable reports.
    again = tmp_path / "second-backup"
    assert backup_workspace(restored, again, evidence_root=restored)["verified"]
    stored = next((backup / "artifacts").glob("*.bin")).read_bytes()
    if encrypted:
        assert content not in stored
        assert artifact["sha256"] not in (backup / "artifact-locations.json").read_text()
    else:
        assert stored == content


def test_artifact_backup_detects_missing_tampered_and_redirected_references(tmp_path):
    state = tmp_path / "state"
    store = CaseStore(state)
    case = store.create("Synthetic artifact integrity")
    report = capture_report(tmp_path)
    store.add(case, report)
    (tmp_path / "capture.bin").write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest"):
        backup_workspace(state, tmp_path / "failed", evidence_root=tmp_path)
    assert not (tmp_path / "failed/manifest.json").exists()
    report = capture_report(tmp_path)
    backup_workspace(state, tmp_path / "backup", evidence_root=tmp_path)
    manifest_path = tmp_path / "backup/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    name = next(key for key in manifest["files"] if key.startswith("artifacts/"))
    manifest["files"]["artifacts/../../escaped.bin"] = manifest["files"].pop(name)
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="filename"):
        verify_backup(tmp_path / "backup")
    assert hashlib.sha256((tmp_path / "capture.bin").read_bytes()).hexdigest() == report.artifacts[0]["sha256"]
