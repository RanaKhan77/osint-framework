"""Offline smoke tests for every command documented in ``examples/README.md``.

The documented rows are parsed from the tables, so a new example joins the
suite automatically and a broken command, drifted flag or dead example link
fails here instead of silently drifting. Each row runs against an isolated
state directory and report directory in ``tmp_path``; the checkout itself is
never written to, and a final check pins that.
"""
import json
import re
import shlex
from pathlib import Path

import pytest
from typer.testing import CliRunner

from osint_framework.cli import app

runner = CliRunner()

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_README = REPO_ROOT / "examples" / "README.md"
EXAMPLES_DIR = EXAMPLES_README.parent


def documented_rows():
    """(example file link, documented command) for each row of the tables."""
    rows = []
    for line in EXAMPLES_README.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        command = re.search(r"`(osint [^`]*)`", line)
        link = re.search(r"\[([^\]]+)\]\(([^)]+)\)", line)
        if command and link:
            rows.append((link.group(2), command.group(1)))
    return rows


ROWS = documented_rows()
assert ROWS, "no documented example commands parsed from examples/README.md"
ROW_IDS = [link for link, _ in ROWS]


def _scrapling_available() -> bool:
    try:
        import scrapling  # noqa: F401
    except ImportError:
        return False
    return True


def _build_args(command: str, state: Path, out: Path) -> list[str]:
    """Documented command argv plus isolated --state/--out routing."""
    argv = shlex.split(command)
    assert argv[0] == "osint", f"documented command must start with osint: {command}"
    args = argv[1:]
    if args[0] in ("import-results", "document"):
        return args + ["--state", str(state), "--out", str(out)]
    if args[:2] == ["case-plan", "preview"]:
        return args + ["--state", str(state)]
    if args[0] == "extract-page":
        if "--out" in args:  # reroute reports/... into the isolated out dir
            idx = args.index("--out")
            args[idx + 1] = str(out / Path(args[idx + 1]).name)
        return args
    raise AssertionError(f"unknown documented command: {command}")


@pytest.fixture(autouse=True)
def _run_from_repo_root(monkeypatch):
    """The README instructs running commands from the repository root."""
    monkeypatch.chdir(REPO_ROOT)


_STATE_DIR_BEFORE = (REPO_ROOT / ".osint-state").exists()
_REPORTS_DIR_BEFORE = (REPO_ROOT / "reports").exists()


@pytest.mark.parametrize("link", ROW_IDS)
def test_documented_example_file_exists(link):
    """Every linked synthetic example file is present in examples/."""
    assert (EXAMPLES_DIR / link).is_file(), f"missing documented example file: {link}"


@pytest.mark.parametrize(("link", "command"), ROWS, ids=ROW_IDS)
def test_documented_command(link, command, tmp_path):
    """Run one documented command row end to end on an isolated state."""
    state = tmp_path / "state"
    out = tmp_path / "out"
    out.mkdir()
    result = runner.invoke(app, ["init", "--state", str(state), "--accept-policy"])
    assert result.exit_code == 0, result.output

    args = _build_args(command, state, out)
    result = runner.invoke(app, args)
    verb = args[0] if args[0] != "case-plan" else "case-plan preview"

    if verb in ("import-results", "document"):
        assert result.exit_code == 0, result.output
        runs = [p for p in out.iterdir() if (p / "report.json").is_file()]
        assert len(runs) == 1, f"expected exactly one findings report, got {len(runs)}"
        report = json.loads((runs[0] / "report.json").read_text(encoding="utf-8"))
        assert report["results"][0]["status"] == "ok", report["results"][0]["status"]
        assert report["results"][0]["findings"], "findings report is empty"
    elif verb == "case-plan preview":
        assert result.exit_code == 0, result.output
        assert result.output.strip().startswith("{"), result.output
        assert "case-plan-v1" in result.output, result.output
    else:  # extract-page
        if "--engine" in args and "scrapling" in args:
            if _scrapling_available():
                assert result.exit_code == 0, result.output
            else:
                # README: "The last command needs the optional extraction
                # packages" — without them the command must fail cleanly
                # with the documented install hint, not with a traceback.
                assert result.exit_code != 0, result.output
                combined = result.output + (getattr(result, "stderr", "") or "")
                assert "extraction" in combined, combined
                return
        assert result.exit_code == 0, result.output
        out_idx = args.index("--out")
        out_file = Path(args[out_idx + 1])
        captured = json.loads(out_file.read_text(encoding="utf-8"))
        assert captured, "extract-page output is empty"
        assert captured["collection_mode"] == "local HTML extraction; supplied URL not visited"


def test_documented_rows_never_write_into_the_checkout():
    """All isolation routing above keeps the checkout clean of run artifacts."""
    assert (REPO_ROOT / ".osint-state").exists() == _STATE_DIR_BEFORE
    assert (REPO_ROOT / "reports").exists() == _REPORTS_DIR_BEFORE
