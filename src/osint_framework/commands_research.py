"""One-command research and a read-only source plan."""

import asyncio
import json
from pathlib import Path

import typer

from .commands_v04 import checked
from .research import research, source_plan
from .workflow import make_context


def register_commands(app):
    @app.command("plan")
    @checked
    def question_plan(query: str, question: str = "What does the available evidence establish, and what remains unknown?",
                      playbook: str = "overview", kind: str = typer.Option("auto", "--type"),
                      region: str | None = None, profile: str = "quick", json_output: bool = typer.Option(False, "--json"),
                      state: Path | None = None, additional_topics: str = "", terms: str = "", languages: str = "en"):
        """Preview research questions, source coverage and gaps; no provider or AI requests."""
        from .planning import ResearchIntent, format_research_plan, plan_research
        context = make_context(query, kind, "Local research planning", True, region=region,
                               search_languages=[s.strip() for s in languages.split(",") if s.strip()],
                               search_terms=[s.strip() for s in terms.split(";") if s.strip()])
        result = plan_research(context, ResearchIntent(question=question, playbook=playbook, profile=profile,
                              additional_playbooks=[s.strip() for s in additional_topics.split(",") if s.strip()]), state=state)
        typer.echo(json.dumps(result, indent=2) if json_output else format_research_plan(result))

    @app.command("assessment")
    @checked
    def assessment(case_id: str, state: Path = Path(".osint-state"), json_output: bool = typer.Option(False, "--json")):
        """Read a cited case assessment; collected facts and analyst conclusions stay distinct."""
        from .assessment import assessment_markdown, review_case
        result = review_case(state, case_id)
        typer.echo(json.dumps(result, indent=2) if json_output else assessment_markdown(result))

    @app.command("research-plan")
    @checked
    def plan(query: str, kind: str = typer.Option("auto", "--type"), profile: str = "broad", state: Path | None = None):
        """Preview source selection and setup gaps without making any provider requests."""
        context = make_context(query, kind, "Local source planning", True)
        typer.echo(json.dumps(source_plan(context, profile=profile, state=state), indent=2))

    @app.command("research")
    @checked
    def run(query: str, purpose: str = typer.Option(...), authorized: bool = typer.Option(False, "--authorized"),
            kind: str = typer.Option("auto", "--type"), profile: str = "broad",
            max_pivots: int = typer.Option(0, min=0, max=5), max_requests: int = typer.Option(80, min=1, max=200),
            question: str = "What does the available evidence establish, and what remains unknown?", playbook: str = "overview",
            languages: str = "en", terms: str = "", additional_topics: str = "",
            case_id: str | None = typer.Option(None, "--case"), state: Path = Path(".osint-state"), out: Path = Path("reports")):
        """Research one identifier. Optional pivots stay inside a domain; results include coverage gaps."""
        context = make_context(query, kind, purpose, authorized, max_requests=max_requests,
                               search_languages=[v.strip() for v in languages.split(",") if v.strip()],
                               search_terms=[v.strip() for v in terms.split(";") if v.strip()])
        from .planning import ResearchIntent
        intent = ResearchIntent(question=question, playbook=playbook, profile=profile,
                                additional_playbooks=[s.strip() for s in additional_topics.split(",") if s.strip()])
        outcome = asyncio.run(research(context, state, out, profile=profile, max_pivots=max_pivots, case_id=case_id, intent=intent))
        typer.echo("Case: " + outcome.case_id)
        for result in outcome.report.results:
            typer.echo(f"{result.module}: {result.status} ({len(result.findings)} findings)")
        for label, path in outcome.paths.items():
            typer.echo(f"{label}: {path.resolve()}")
