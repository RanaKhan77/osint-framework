import json
import time

import pytest
from typer.testing import CliRunner

from osint_framework.cli import app
from osint_framework.core.health import SourceHealth

runner = CliRunner()


def run_source_health(state):
    result = runner.invoke(app, ["source-health", "--state", str(state)])
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


def test_source_health_cli_on_empty_state_outputs_empty_object(tmp_path):
    assert run_source_health(tmp_path) == {}


def test_source_health_cli_reports_counters_and_source_keys(tmp_path):
    now = time.time()
    health = SourceHealth(tmp_path)
    health.record("alpha", "ok", elapsed_ms=5, now=now - 60)
    health.record("alpha", "error", elapsed_ms=7, now=now - 50)
    health.record("beta", "empty", now=now - 40)

    data = run_source_health(tmp_path)
    assert set(data) == {"alpha", "beta"}
    assert data["alpha"]["successes"] == 1 and data["alpha"]["failures"] == 1
    assert data["alpha"]["consecutive"] == 1 and data["alpha"]["status"] == "error"
    assert data["alpha"]["elapsed_ms"] == 7
    assert data["alpha"]["last_success_at"] == pytest.approx(now - 60, abs=1)
    assert data["beta"]["successes"] == 1 and data["beta"]["failures"] == 0
    assert data["beta"]["last_success_at"] is not None


def test_source_health_cli_marks_three_errors_paused_then_expired(tmp_path):
    now = time.time()
    health = SourceHealth(tmp_path)
    for stamp in (now - 10, now - 9, now - 8):
        health.record("cooldown", "error", now=stamp)
    for stamp in (now - 950, now - 949, now - 948):
        health.record("expired", "error", now=stamp)

    data = run_source_health(tmp_path)
    assert data["cooldown"]["paused"] is True
    assert data["cooldown"]["consecutive"] == 3 and data["cooldown"]["failures"] == 3
    assert data["cooldown"]["blocked_until"] == pytest.approx(now - 8 + 900, abs=1)
    # The 900-second window has lapsed for "expired": pause flag drops, recorded status stays.
    assert data["expired"]["paused"] is False
    assert data["expired"]["status"] == "error" and data["expired"]["consecutive"] == 3


def test_source_health_cli_flags_records_older_than_a_day_stale(tmp_path):
    now = time.time()
    health = SourceHealth(tmp_path)
    health.record("fresh", "ok", now=now - 3600)
    health.record("old", "error", now=now - 86460)

    data = run_source_health(tmp_path)
    assert data["fresh"]["stale"] is False
    assert data["old"]["stale"] is True


def test_source_health_cli_success_resets_consecutive_and_updates_last_success(tmp_path):
    now = time.time()
    health = SourceHealth(tmp_path)
    health.record("recovered", "ok", now=now - 1000)
    health.record("recovered", "error", now=now - 900)
    health.record("recovered", "error", now=now - 800)
    health.record("recovered", "ok", now=now - 10)

    data = run_source_health(tmp_path)
    assert data["recovered"]["consecutive"] == 0
    assert data["recovered"]["successes"] == 2 and data["recovered"]["failures"] == 2
    assert data["recovered"]["status"] == "ok"
    assert data["recovered"]["last_success_at"] == pytest.approx(now - 10, abs=1)


def test_source_health_cli_json_is_valid_and_leaks_no_queries_errors_or_credentials(tmp_path):
    now = time.time()
    health = SourceHealth(tmp_path)
    for source, status in (("alpha", "ok"), ("gamma", "rate_limited"), ("delta", "error")):
        health.record(source, status, now=now - 30)

    raw = runner.invoke(app, ["source-health", "--state", str(tmp_path)])
    assert raw.exit_code == 0, raw.output
    text = raw.output
    data = json.loads(text)
    assert set(data) == {"alpha", "gamma", "delta"}
    allowed = {"source", "status", "at", "successes", "failures", "consecutive",
               "blocked_until", "elapsed_ms", "paused", "last_success_at", "stale"}
    for source, row in data.items():
        assert set(row) == allowed
        assert row["source"] == source
        assert row["status"] in {"ok", "empty", "error", "rate_limited"}
        for key, value in row.items():
            if key in ("source", "status"):
                continue
            assert isinstance(value, (int, float, bool)) or value is None
    assert "query" not in text.lower()
    assert "credential" not in text.lower()
    # Raw provider error text never has a field to leak: only the coarse status is stored.
    assert data["gamma"]["status"] == "rate_limited"
