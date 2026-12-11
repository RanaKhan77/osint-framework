"""Offline extraction workbench and explicit repository capability inventory."""

import json
from pathlib import Path

import typer

from .commands_v04 import checked
from .core.http import SourceSkipped
from .extraction import MAX_HTML, extract_page


def read_html(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_HTML + 1)
    if len(raw) > MAX_HTML:
        raise ValueError("HTML file exceeds 5 MB")
    return raw.decode("utf-8-sig")


def register_commands(app):
    @app.command("extract-page")
    @checked
    def extract(file: Path, url: str = typer.Option(...), engine: str = "structured",
                css: str | None = None, xpath: str | None = None, reference: Path | None = None,
                out: Path | None = None):
        """Extract saved UTF-8 HTML locally; optional Scrapling selector and reference HTML."""
        try:
            result = extract_page(read_html(file), url, engine=engine, css=css, xpath=xpath,
                                  reference=read_html(reference) if reference else None)
        except SourceSkipped as exc:
            raise ValueError(str(exc)) from exc
        result["collection_mode"] = "local HTML extraction; supplied URL not visited"
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            typer.echo(str(out.resolve()))
        else:
            typer.echo(text)

    @app.command("repository-coverage")
    def coverage():
        """List supported capabilities and remaining gaps; no network access."""
        from .repository_coverage import repository_coverage
        typer.echo(json.dumps(repository_coverage(), indent=2))
