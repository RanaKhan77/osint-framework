"""Case planning and local media review commands."""

import json
from pathlib import Path

import typer

from .case_plans import CasePlans, preview_plan
from .commands_v04 import checked


def register_commands(app):
    plans = typer.Typer(help="Preview and queue multiple identifiers in a single case")
    app.add_typer(plans, name="case-plan")
    backups = typer.Typer(help="Verified SQLite backups with optional captured evidence recovery")
    app.add_typer(backups, name="workspace-backup")

    @backups.command("create")
    @checked
    def backup(out: Path, state: Path = Path(".osint-state"), evidence_root: Path | None = None):
        from .backup import backup_workspace
        typer.echo(json.dumps(backup_workspace(state, out, evidence_root=evidence_root), indent=2))

    @backups.command("verify")
    @checked
    def verify(directory: Path):
        from .backup import verify_backup
        typer.echo(json.dumps(verify_backup(directory), indent=2))

    @backups.command("restore")
    @checked
    def restore(directory: Path, out: Path):
        from .backup import restore_workspace
        typer.echo(json.dumps(restore_workspace(directory, out), indent=2))

    @plans.command("preview")
    @checked
    def preview(file: Path, state: Path | None = None):
        typer.echo(json.dumps(preview_plan(read_request(file), state=state), indent=2))

    @plans.command("create")
    @checked
    def create(case_id: str, file: Path, state: Path = Path(".osint-state")):
        typer.echo(json.dumps(CasePlans(state).create_plan(case_id, read_request(file)), indent=2))

    @plans.command("list")
    @checked
    def list_plans(case_id: str, state: Path = Path(".osint-state")):
        typer.echo(json.dumps(CasePlans(state).list_plans(case_id), indent=2))

    @plans.command("queue")
    @checked
    def queue(case_id: str, plan_id: str, state: Path = Path(".osint-state")):
        typer.echo(json.dumps(CasePlans(state).queue_plan(case_id, plan_id), indent=2))

    @app.command("case-hold")
    @checked
    def hold(case_id: str, reason: str = typer.Option(...), release: bool = False, state: Path = Path(".osint-state")):
        from .maintenance import set_case_hold
        typer.echo(json.dumps(set_case_hold(state, case_id, not release, reason), indent=2))

    @app.command("inspect-media")
    @checked
    def media(file: Path, compare: Path | None = None):
        """Inspect local image metadata and compare image hashes; performs no network requests."""
        from .media import inspect_image
        result = inspect_image(file)
        if compare:
            other = inspect_image(compare)
            distance = (int(result["dhash"], 16) ^ int(other["dhash"], 16)).bit_count()
            result["comparison"] = {"sha256": other["sha256"], "exact_duplicate": result["sha256"] == other["sha256"],
                                    "dhash_distance": distance,
                                    "note": "Visual similarity is a review aid, never a person or provenance match."}
        typer.echo(json.dumps(result, indent=2))


def read_request(file):
    from .integrations.imports import _decode
    with file.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Plan file exceeds 64 KB")
    return _decode(raw.decode("utf-8-sig"))
