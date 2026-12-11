"""Verified SQLite workspace snapshots. External evidence storage is separate."""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import ExitStack
from pathlib import Path

from .core.schema import utcnow

MAX_BYTES = 500_000_000


def _digest(file):
    digest, size = hashlib.sha256(), 0
    with file.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            size += len(block)
            if size > MAX_BYTES:
                raise ValueError("Workspace backup exceeds its 500 MB file limit")
            digest.update(block)
    return {"bytes": size, "sha256": digest.hexdigest()}


def _local_only():
    if os.environ.get("OSINT_DATABASE_URL"):
        raise ValueError("SQLite backup only; use your PostgreSQL database backup and recovery procedure")


def backup_workspace(state, out, *, evidence_root=None):
    """Require stopped workers; hold write locks while taking SQLite online snapshots."""
    _local_only()
    state, out = Path(state).resolve(), Path(out).resolve()
    if not state.is_dir() or not (state / "cases.sqlite3").is_file():
        raise ValueError("Choose an existing SQLite case workspace")
    if out == state or state in out.parents or out.exists():
        raise ValueError("Choose a new backup directory outside the workspace")
    # These are application state files, not an arbitrary recursive file copier.
    files = sorted([*state.glob("*.sqlite3"), *state.glob("vault.json")])
    if len(files) > 30 or any(f.is_symlink() or not f.is_file() for f in files):
        raise ValueError("Unsupported workspace layout")
    if sum(f.stat().st_size for f in files) > MAX_BYTES:
        raise ValueError("Workspace exceeds the 500 MB snapshot limit")
    if evidence_root is not None:
        from .core.vault import Vault
        vault = Vault(state)
    with ExitStack() as stack:
        for file in files:
            if file.suffix == ".sqlite3":
                locked = sqlite3.connect(file, timeout=5)
                stack.callback(locked.close)
                locked.execute("BEGIN IMMEDIATE")
                if file.name == "cases.sqlite3" and locked.execute("SELECT 1 FROM sqlite_master WHERE name='jobs'").fetchone():
                    if locked.execute("SELECT 1 FROM jobs WHERE status='running' LIMIT 1").fetchone():
                        raise ValueError("Stop workers and resolve running jobs before backup")
        out.mkdir(parents=True, exist_ok=False)
        manifest = {"format": "osint-workspace-backup-v1", "created_at": utcnow().isoformat(), "files": {},
                    "scope": "SQLite state and vault manifest only. Reports, page artifacts, original imports, credentials and external databases are not included."}
        for file in files:
            target = out / file.name
            if file.suffix == ".sqlite3":
                # Read via a second connection: backing up the write-lock connection itself can hang.
                with sqlite3.connect(file.as_uri() + "?mode=ro", uri=True, timeout=5) as source:
                    destination = sqlite3.connect(target)
                    try:
                        source.backup(destination)
                    finally:
                        destination.close()
            else:
                target.write_bytes(file.read_bytes())
            manifest["files"][file.name] = _digest(target)
        if evidence_root is not None:
            manifest["format"] = "osint-workspace-backup-v2"
            _backup_artifacts(out, vault, evidence_root, manifest)
            manifest["scope"] = "SQLite state, vault manifest and every artifact referenced by saved reports. Ciphertext is preserved. Unreferenced exports, original imports, credentials and unfinished crawl caches are excluded."
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return verify_backup(out)


def _backup_artifacts(out, vault, evidence_root, manifest):
    from .core.schema import RunReport
    from .evidence import artifact_bytes, artifact_path, read_limited
    index, total_reports, total_payload = {}, 0, 0
    total_bytes = sum(row["bytes"] for row in manifest["files"].values())
    with sqlite3.connect((out / "cases.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
        for run_id, payload, expected in db.execute("SELECT run_id,payload,sha256 FROM reports ORDER BY run_id"):
            total_reports += 1
            total_payload += len(payload.encode())
            if total_reports > 2000 or total_payload > 64_000_000:
                raise ValueError("Artifact backup exceeds 2000 reports / 64 MB report scan limit")
            plain = vault.decode(payload, "report:" + run_id)
            if hashlib.sha256(plain.encode()).hexdigest() != expected:
                raise ValueError("Stored report digest mismatch")
            report = RunReport.model_validate_json(plain)
            for artifact in report.artifacts:
                key = hashlib.sha256(str(artifact["path"]).encode()).hexdigest()
                if key in index:
                    if (index[key]["sha256"], index[key]["bytes"]) != (artifact["sha256"], artifact["bytes"]):
                        raise ValueError("Conflicting artifact versions at one path")
                    continue
                if len(index) >= 2000:
                    raise ValueError("Backup exceeds 2000 referenced artifacts")
                # Verify plaintext against its report, then preserve the original encrypted bytes.
                artifact_bytes(artifact, vault, evidence_root)
                stored = read_limited(artifact_path(artifact, vault, evidence_root))
                from .core.vault import MAGIC
                if vault.enabled and not stored.startswith(MAGIC):
                    raise ValueError("Encrypted artifact changed to plaintext during backup")
                content = vault.decrypt(stored[len(MAGIC):], "artifact") if vault.enabled and stored.startswith(MAGIC) else stored
                if hashlib.sha256(content).hexdigest() != artifact["sha256"] or len(content) != artifact["bytes"]:
                    raise ValueError("Artifact changed during backup")
                name = "artifacts/" + hashlib.sha256(stored).hexdigest() + ".bin"
                if name not in manifest["files"]:
                    total_bytes += len(stored)
                    if total_bytes > MAX_BYTES:
                        raise ValueError("Backup exceeds 500 MB")
                    (out / "artifacts").mkdir(exist_ok=True)
                    with (out / name).open("xb") as stream:
                        stream.write(stored)
                    manifest["files"][name] = _digest(out / name)
                index[key] = {"relative_path": name, "sha256": artifact["sha256"], "bytes": artifact["bytes"]}
    target = out / "artifact-locations.json"
    target.write_text(vault.encode(json.dumps(index, sort_keys=True), "artifact-locations"), encoding="utf-8")
    manifest["files"][target.name] = _digest(target)


def verify_backup(directory):
    directory = Path(directory).resolve()
    with (directory / "manifest.json").open("rb") as stream:
        raw = stream.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("Backup manifest exceeds 1 MB")
    from .integrations.imports import _decode
    manifest = _decode(raw.decode("utf-8"))
    if not isinstance(manifest, dict) or manifest.get("format") not in {"osint-workspace-backup-v1", "osint-workspace-backup-v2"}:
        raise ValueError("Unknown backup format")
    artifacts = manifest["format"] == "osint-workspace-backup-v2"
    files = manifest.get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= (2031 if artifacts else 30) or "cases.sqlite3" not in files:
        raise ValueError("Backup needs a bounded file manifest including cases.sqlite3")
    if artifacts and "artifact-locations.json" not in files:
        raise ValueError("Artifact backup is missing its relocation index")
    total = 0
    for name, expected in files.items():
        asset = isinstance(name, str) and artifacts and re.fullmatch(r"artifacts/[a-f0-9]{64}\.bin", name)
        simple = (isinstance(name, str) and Path(name).name == name and not any(c in name for c in "/\\:")
                  and (name.endswith(".sqlite3") or name == "vault.json" or artifacts and name == "artifact-locations.json"))
        if not (asset or simple):
            raise ValueError("Invalid backup filename")
        file = directory / name
        if (file.is_symlink() or not file.is_file() or file.resolve() != file.absolute()
                or not file.resolve().is_relative_to(directory)):
            raise ValueError("Backup contains a missing or redirected file")
        actual = _digest(file)
        if actual != expected:
            raise ValueError("Backup file hash or size mismatch")
        total += actual["bytes"]
        if total > MAX_BYTES:
            raise ValueError("Backup exceeds 500 MB")
        if file.suffix == ".sqlite3":
            connection = sqlite3.connect(file.as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                connection.execute("PRAGMA trusted_schema=OFF")
                if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("Backup SQLite integrity check failed")
            finally:
                connection.close()
    return {"verified": True, "files": files, "bytes": total, "artifacts_included": artifacts, "scope": manifest.get("scope", "Workspace database snapshot"),
            "note": "Hashes detect accidental changes; sign the manifest separately if authenticity is required."}


def restore_workspace(backup, out):
    _local_only()
    backup, out = Path(backup).resolve(), Path(out).resolve()
    if out.exists() or out == backup or backup in out.parents:
        raise ValueError("Restore requires a new directory outside the backup; existing workspaces are never overwritten")
    verified = verify_backup(backup)
    out.mkdir(parents=True, exist_ok=False)
    # Retain a failed partial destination for inspection; never overwrite/reuse it.
    for name, expected in verified["files"].items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        with (backup / name).open("rb") as source, (out / name).open("xb") as target:
            size = 0
            while block := source.read(1024 * 1024):
                size += len(block)
                if size > expected["bytes"]:
                    raise ValueError("Backup changed during restore")
                target.write(block)
        if _digest(out / name) != expected:
            raise ValueError("Backup changed during restore; discard this incomplete restore")
    # A restored scheduler must never silently reissue old collection jobs.
    with sqlite3.connect(out / "cases.sqlite3") as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='jobs'").fetchone():
            db.execute("UPDATE jobs SET status='cancelled',cancelled=1,remaining=1,lease=NULL,lease_until=NULL,error='Restored backup; review before requeueing' WHERE status IN ('queued','running')")
    return {"restored": True, "out": str(out), "files_verified_before_restore": len(verified["files"]),
            "evidence_root": str(out) if verified["artifacts_included"] else None,
            "note": "Pending jobs were cancelled. Included artifacts resolve through a local mapping; immutable report payloads and hashes are unchanged. Encrypted state needs its original passphrase. Unfinished crawl caches are not recovered."}
