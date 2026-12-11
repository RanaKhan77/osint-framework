"""CLI access to the shared research, recovery, archive and review services."""

import asyncio
import json
from pathlib import Path

import typer

from .commands_v04 import checked


def emit(value):
    typer.echo(json.dumps(value, ensure_ascii=False, indent=2))


def register_commands(app):
    @app.command("organization-candidates")
    @checked
    def organization_candidates(case_id: str, state: Path = Path(".osint-state")):
        """Review cited organization-name similarities without automatic merging."""
        from .organization_review import review_organizations
        emit(review_organizations(state, case_id))

    @app.command("media-duplicates")
    @checked
    def media_duplicates(directory: Path, distance: int = 6):
        """Compare up to 50 supplied local images using exact and perceptual hashes."""
        from .media_duplicates import compare_images
        emit(compare_images(directory, distance=distance))

    @app.command("personal-test")
    @checked
    def personal_test(out: Path):
        """Create four offline fictional cases and an expected-results guide in a new directory."""
        from .personal_test import build_personal_test
        emit(build_personal_test(out))

    @app.command("media-source")
    @checked
    def media_source(file: Path, search: bool = typer.Option(False, "--search"), state: Path = Path(".osint-state")):
        """Preview locally; --search explicitly sends only a file hash to Commons for source candidates."""
        from .core.audit import AuditLog
        from .core.http import HttpClient
        from .core.ratelimit import RateLimiter
        from .media_source import lookup_media_source, media_source_plan
        plan = media_source_plan(file)
        if not search:
            emit(plan)
            return
        audit = AuditLog(state)
        audit.append("media_source_requested", {"sha256": plan["sha256"], "destination": plan["destination"], "disclosure": plan["disclosure"]})
        async def collect():
            async with HttpClient(RateLimiter(audit), max_requests=2) as http:
                return await lookup_media_source(plan, http)
        try:
            result = asyncio.run(collect())
        except Exception:
            audit.append("media_source_failed", {"sha256": plan["sha256"]})
            raise
        audit.append("media_source_completed", {"sha256": plan["sha256"], "status": result["status"], "matches": len(result["matches"])})
        emit(result)

    @app.command("trace-citations")
    @checked
    def citations(case_id: str, max_depth: int = 3, state: Path = Path(".osint-state")):
        """Trace recorded publication references and prioritize uncollected originals without fetching them."""
        from .citation_tracing import trace_citations
        emit(trace_citations(state, case_id, max_depth=max_depth))

    @app.command("command-plan")
    @checked
    def command_plan(request: str, state: Path | None = None):
        """Interpret a plain-language request locally and preview an editable research plan."""
        from .command_planner import interpret_command
        emit(interpret_command(request, state=state))

    @app.command("source-catalogue")
    @checked
    def catalogue(text: str = "", category: str = "", input_type: str = "", access: str = "", language: str = "", geography: str = "", state: Path = Path(".osint-state")):
        """Search source capabilities and observed health without provider requests."""
        from .source_catalogue import source_catalogue
        emit(source_catalogue(state, text=text, category=category, input_type=input_type, access=access, language=language, geography=geography))

    @app.command("resume-job")
    @checked
    def resume(identifier: str, state: Path = Path(".osint-state")):
        """Requeue a stopped one-shot job, retaining its checkpoint and original budget."""
        from .jobs import JobStore
        emit(JobStore(state).resume(identifier))

    @app.command("review-log")
    @checked
    def review_log(case_id: str, entry: Path | None = None, state: Path = Path(".osint-state")):
        """Read review history, or append a cited ReviewEntry JSON file."""
        from .evidence import read_limited
        from .review_ledger import entries, record_entry
        emit(record_entry(state, case_id, json.loads(read_limited(entry, 100_000))) if entry else entries(state, case_id))

    @app.command("research-graph")
    @checked
    def graph(case_id: str, state: Path = Path(".osint-state")):
        from .review_ledger import review_graph
        emit(review_graph(state, case_id))

    @app.command("next-questions")
    @checked
    def next_questions(case_id: str, state: Path = Path(".osint-state")):
        from .research_methods import next_questions
        emit(next_questions(state, case_id))

    @app.command("assistant")
    @checked
    def assistant(case_id: str, question: str, mode: str = "verify", local_model: str | None = None, state: Path = Path(".osint-state")):
        """Default: offline cited observations. --local-model explicitly sends this case's eligible excerpts to local Ollama."""
        from .assistant import assist, local_assist
        emit(asyncio.run(local_assist(state, case_id, question, local_model, mode=mode)) if local_model else assist(state, case_id, question, mode=mode))

    @app.command("query-variants")
    @checked
    def variants(subject: str, languages: str = "en", terms: str = ""):
        from .research_methods import query_variants
        emit(query_variants(subject, languages=languages.split(","), terms=[s.strip() for s in terms.split(",") if s.strip()]))

    @app.command("compare-documents")
    @checked
    def compare(before: Path, after: Path, language: str = "eng"):
        from .research_methods import compare_documents
        emit(asyncio.run(compare_documents(before, after, language=language)))

    @app.command("archive-review")
    @checked
    def archive(file: Path, out: Path | None = None):
        """Inspect WARC/WACZ locally; optional inert HTML view, without active replay."""
        from .archive_review import archive_html, inspect_archive
        result = inspect_archive(file)
        if out:
            with out.open("x", encoding="utf-8") as stream:
                stream.write(archive_html(result))
            emit({"out": str(out.resolve()), "records": len(result["records"]), "network_requests": 0})
        else:
            emit(result)

    @app.command("redacted-assessment")
    @checked
    def redacted(case_id: str, state: Path = Path(".osint-state")):
        from .redaction import redacted_assessment
        emit(redacted_assessment(state, case_id))

    @app.command("archive-export")
    @checked
    def archive_export(file: Path, out: Path, evidence_root: Path, state: Path = Path(".osint-state"), tool_python: Path | None = None):
        """Export preserved evidence with upstream Webrecorder WACZ, without network access."""
        from .archive_export import export_wacz
        from .evidence import load_report
        emit(export_wacz(load_report(file, state), out, state, evidence_root, python=tool_python))

    @app.command("archive-replay")
    @checked
    def archive_replay(file: Path, assets: Path | None = None):
        """Open a dedicated local replay browser; external requests and downloads are blocked."""
        from .archive_replay import replay
        emit(asyncio.run(replay(file, assets=assets)))

    @app.command("media-scenes")
    @checked
    def scenes(file: Path, out: Path, threshold: float = 0.35, max_frames: int = 12):
        """Extract local video scene-change candidates with bounded FFmpeg decoding."""
        from .media_frames import scene_frames
        emit(scene_frames(file, out, threshold=threshold, max_frames=max_frames))

    @app.command("media-frames")
    @checked
    def frames(file: Path, out: Path, seconds: str = "0,5,10"):
        """Sample up to 12 local video timestamps with an installed FFmpeg."""
        from .media_frames import sample_frames
        emit(sample_frames(file, out, [float(v) for v in seconds.split(",")]))

    @app.command("geographic-context")
    @checked
    def geography(case_id: str, state: Path = Path(".osint-state")):
        from .review_ledger import geographic_context
        emit(geographic_context(state, case_id))
