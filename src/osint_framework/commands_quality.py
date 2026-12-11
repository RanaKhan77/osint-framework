"""Explicit benchmark, provider diagnostics and reviewed follow-up commands."""

import asyncio
import json
import os
from pathlib import Path

import typer

from .benchmark import evaluate
from .commands_v04 import checked
from .core.health import SourceHealth
from .followups import Followups
from .provider_checks import check_providers


def register_commands(app):
    @app.command("research-benchmark")
    @checked
    def research_benchmark(dataset: Path | None = None, out: Path | None = None):
        """Evaluate labelled organization candidates, quotation validation and changed collection scope."""
        from .research_evaluation import evaluate_research
        result = evaluate_research(dataset)
        text = json.dumps(result, ensure_ascii=False, indent=2)
        if out:
            with out.open("x", encoding="utf-8") as stream:
                stream.write(text)
        typer.echo(text)
        if not result["passed"]:
            raise typer.Exit(1)

    @app.command("deployment-load-check")
    @checked
    def deployment_load_check(base_url: str, requests: int = 60, concurrency: int = 3, out: Path | None = None):
        """Run a bounded read-only HTTP workload using OSINT_ACCEPTANCE_TOKEN; existing quotas apply."""
        from .acceptance import check_http_workload
        result = asyncio.run(check_http_workload(base_url, os.environ.get("OSINT_ACCEPTANCE_TOKEN", ""), requests=requests, concurrency=concurrency))
        text = json.dumps(result, indent=2)
        if out:
            with out.open("x", encoding="utf-8") as stream:
                stream.write(text)
        typer.echo(text)
        if not result["passed"]:
            raise typer.Exit(1)

    @app.command("deployment-check")
    @checked
    def deployment_check(base_url: str):
        """Probe your service using OSINT_ACCEPTANCE_TOKEN; HTTPS or loopback only."""
        from .acceptance import check_deployment
        result = asyncio.run(check_deployment(base_url, os.environ.get("OSINT_ACCEPTANCE_TOKEN", "")))
        typer.echo(json.dumps(result, indent=2))
        if not result["passed"]:
            raise typer.Exit(1)

    @app.command("benchmark")
    @checked
    def benchmark(dataset: Path | None = None, out: Path | None = None):
        """Measure offline labelled extraction; optionally supply a custom v1 dataset."""
        result = evaluate(dataset)
        text = json.dumps(result, indent=2)
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        typer.echo(text)
        if not result["passed"]:
            raise typer.Exit(1)

    @app.command("source-health")
    @checked
    def health(state: Path = Path(".osint-state")):
        """Show recorded outcomes and temporary pauses; no network requests."""
        typer.echo(json.dumps(SourceHealth(state).snapshot(), indent=2))

    @app.command("check-providers")
    @checked
    def providers(sources: str, authorized: bool = typer.Option(False, "--authorized"), state: Path = Path(".osint-state")):
        """Run up to eight explicit public-reference provider contract checks."""
        result = asyncio.run(check_providers(state, [name.strip() for name in sources.split(",")], authorized=authorized))
        typer.echo(json.dumps(result, indent=2))
        if any(row["status"] not in {"ok", "empty"} for row in result):
            raise typer.Exit(1)

    @app.command("followups")
    @checked
    def followups(case_id: str, state: Path = Path(".osint-state"), propose: bool = False):
        """List or generate evidence-linked proposals without collecting anything."""
        store = Followups(state)
        typer.echo(json.dumps(store.propose(case_id) if propose else store.list_proposals(case_id), indent=2))

    @app.command("review-followup")
    @checked
    def review(case_id: str, identifier: str, reason: str = typer.Option(...), approve: bool = typer.Option(False, "--approve"),
               state: Path = Path(".osint-state")):
        """Approve and queue one follow-up, or reject it. Workers perform approved collection."""
        typer.echo(json.dumps(Followups(state).decide(case_id, identifier, approve=approve, reason=reason), indent=2))
