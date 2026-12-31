"""Offline regression tests for scripts/check_secrets.py (issue #41).

Synthetic tokens are assembled at runtime from string pieces, so the repository-wide
credential-pattern check never sees a full match inside this source file. Assertions
report fixture paths and booleans, never token values.
"""

import importlib.util
from pathlib import Path

import pytest

SCRIPT_PATH = Path.cwd() / "scripts" / "check_secrets.py"


def load_scanner():
    spec = importlib.util.spec_from_file_location("check_secrets_under_test", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def github_token():
    return "gh" + "p_" + "x" * 36


def aws_access_id():
    return "AK" + "IA" + "1" * 16


def private_key_header():
    return "-----BEGIN " + "RSA " + "PRIVATE KEY-----"


def settings_pair():
    return "api" + "_key = '" + "q" * 30 + "'"


def test_scan_reports_runtime_assembled_matches(tmp_path):
    scanner = load_scanner()
    (tmp_path / "sample.py").write_text("note = " + repr(github_token()) + "\n", encoding="utf-8")
    (tmp_path / "creds.txt").write_text(
        aws_access_id() + "\n" + private_key_header() + "\n", encoding="utf-8"
    )
    (tmp_path / "settings.txt").write_text(settings_pair() + "\n", encoding="utf-8")
    findings = scanner.scan(tmp_path)
    assert set(findings) == {"sample.py", "creds.txt", "settings.txt"}


def test_scan_ignores_clean_files(tmp_path):
    scanner = load_scanner()
    (tmp_path / "clean.txt").write_text(
        "ordinary notes with no credential-shaped content\n", encoding="utf-8"
    )
    assert scanner.scan(tmp_path) == []


def test_scan_skips_excluded_directories(tmp_path):
    scanner = load_scanner()
    hidden = tmp_path / ".venv"
    hidden.mkdir()
    (hidden / "leak.txt").write_text(github_token() + "\n", encoding="utf-8")
    assert scanner.scan(tmp_path) == []


def test_scan_skips_oversized_files(tmp_path):
    scanner = load_scanner()
    oversized = tmp_path / "big.txt"
    oversized.write_text("y" * 1_000_002 + "\n" + github_token() + "\n", encoding="utf-8")
    assert scanner.scan(tmp_path) == []


def test_cli_failure_keeps_message_style(tmp_path, monkeypatch):
    scanner = load_scanner()
    (tmp_path / "leak.txt").write_text(private_key_header() + "\n", encoding="utf-8")
    monkeypatch.setattr(scanner, "ROOT", tmp_path)
    with pytest.raises(SystemExit) as excinfo:
        scanner.main()
    assert excinfo.value.code == "Potential credentials in: leak.txt"


def test_cli_success_message(tmp_path, monkeypatch, capsys):
    scanner = load_scanner()
    (tmp_path / "clean.txt").write_text("nothing to see here\n", encoding="utf-8")
    monkeypatch.setattr(scanner, "ROOT", tmp_path)
    scanner.main()
    assert capsys.readouterr().out.strip() == "Credential-pattern check passed"
