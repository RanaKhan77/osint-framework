"""Regression tests for the two documented `osint --version` paths.

Covers the source-tree fallback used when installed distribution metadata
is unavailable, and invocation through `python -m osint_framework`
(documented as equivalent to the `osint` console script).
"""

import subprocess
import sys
from importlib.metadata import PackageNotFoundError

from typer.testing import CliRunner

from osint_framework import __version__
from osint_framework.cli import app, package_version

runner = CliRunner()


def test_package_version_falls_back_to_source_tree(monkeypatch):
    def raise_not_found(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr("osint_framework.cli.metadata_version", raise_not_found)
    assert package_version() == __version__


def test_version_flag_prints_one_line_when_metadata_missing(monkeypatch):
    def raise_not_found(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr("osint_framework.cli.metadata_version", raise_not_found)
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0, result.output
    assert result.output.count("\n") == 1
    assert result.output.strip() == f"osint {__version__}"


def test_module_entry_point_matches_console_script(tmp_path):
    proc = subprocess.run(
        [sys.executable, "-m", "osint_framework", "--version"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.count("\n") == 1
    assert proc.stdout.strip() == f"osint {__version__}"
