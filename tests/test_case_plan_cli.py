"""CLI regression tests for the `case-plan` create, list and queue wrappers (#62)."""

import json

from typer.testing import CliRunner

from osint_framework.case_plans import CasePlans
from osint_framework.cli import app
from osint_framework.core.cases import CaseStore

runner = CliRunner()

REQUEST = {"purpose": "Synthetic multi seed case", "authorized": True, "max_requests": 31,
           "seeds": [{"type": "phone", "query": "+12025550123"},
                     {"type": "email", "query": "hello@example.org"}]}


def write_plan(tmp_path):
    file = tmp_path / "plan.json"
    file.write_text(json.dumps(REQUEST))
    return file


def test_case_plan_cli_create_list_and_queue_roundtrip(tmp_path):
    state = tmp_path / "state"
    created = runner.invoke(app, ["cases", "create", "Synthetic case-plan CLI case",
                                   "--state", str(state)])
    assert created.exit_code == 0, created.output
    case_id = created.output.strip()
    file = write_plan(tmp_path)

    previewed = runner.invoke(app, ["case-plan", "preview", str(file)])
    assert previewed.exit_code == 0, previewed.output
    assert json.loads(previewed.output)["schema_version"] == "case-plan-v1"

    made = runner.invoke(app, ["case-plan", "create", case_id, str(file),
                               "--state", str(state)])
    assert made.exit_code == 0, made.output
    plan = json.loads(made.output)
    assert plan["case_id"] == case_id and plan["status"] == "draft" and plan["job_ids"] == []
    assert plan["plan"]["schema_version"] == "case-plan-v1"
    assert plan["plan"]["http_budget"] == 31
    assert [e["context"]["input_type"] for e in plan["plan"]["entries"]] == ["phone", "email"]
    assert "phone_local" in plan["plan"]["entries"][0]["sources"]

    listed = runner.invoke(app, ["case-plan", "list", case_id, "--state", str(state)])
    assert listed.exit_code == 0, listed.output
    rows = json.loads(listed.output)
    assert isinstance(rows, list) and [r["id"] for r in rows] == [plan["id"]]
    assert rows[0]["status"] == "draft" and rows[0]["plan"]["http_budget"] == 31

    other = CaseStore(state).create("Synthetic unlisted case")
    scoped = runner.invoke(app, ["case-plan", "list", other, "--state", str(state)])
    assert scoped.exit_code == 0, scoped.output
    assert json.loads(scoped.output) == []

    assert runner.invoke(app, ["init", "--accept-policy", "--state", str(state)]).exit_code == 0
    queued = runner.invoke(app, ["case-plan", "queue", case_id, plan["id"], "--state", str(state)])
    assert queued.exit_code == 0, queued.output
    first = json.loads(queued.output)
    assert first["status"] == "queued" and len(first["job_ids"]) == 2

    repeat = runner.invoke(app, ["case-plan", "queue", case_id, plan["id"], "--state", str(state)])
    assert repeat.exit_code == 0, repeat.output
    assert json.loads(repeat.output)["job_ids"] == first["job_ids"]
    assert len(CasePlans(state).jobs(case_id)) == 2


def test_case_plan_cli_rejects_bad_case_and_bad_plan_without_side_effects(tmp_path):
    state = tmp_path / "state"
    case_id = CaseStore(state).create("Synthetic error case")
    file = write_plan(tmp_path)

    wrong_case = runner.invoke(app, ["case-plan", "create", "missing-case", str(file),
                                      "--state", str(state)])
    assert wrong_case.exit_code == 2 and "Traceback" not in wrong_case.output

    malformed = tmp_path / "invalid.json"
    malformed.write_text(json.dumps({"purpose": "nope", "authorized": False,
                                     "seeds": [{"type": "phone", "query": "+12025550123"}]}))
    rejected = runner.invoke(app, ["case-plan", "create", case_id, str(malformed),
                                     "--state", str(state)])
    assert rejected.exit_code == 2 and "Traceback" not in rejected.output

    oversized = tmp_path / "oversized.json"
    oversized.write_text(" " * 65537)
    too_big = runner.invoke(app, ["case-plan", "create", case_id, str(oversized),
                                    "--state", str(state)])
    assert too_big.exit_code == 2 and "Traceback" not in too_big.output

    listed = runner.invoke(app, ["case-plan", "list", case_id, "--state", str(state)])
    assert listed.exit_code == 0, listed.output
    assert json.loads(listed.output) == []


def test_case_plan_cli_queue_gates_policy_and_unknown_plan(tmp_path):
    state = tmp_path / "state"
    store = CasePlans(state)
    case_id = store.create("Synthetic queue gate case")
    plan_id = store.create_plan(case_id, REQUEST)["id"]

    gated = runner.invoke(app, ["case-plan", "queue", case_id, plan_id, "--state", str(state)])
    assert gated.exit_code == 2 and "policy" in gated.output

    assert runner.invoke(app, ["init", "--accept-policy", "--state", str(state)]).exit_code == 0
    unknown = runner.invoke(app, ["case-plan", "queue", case_id, "not-a-plan",
                                    "--state", str(state)])
    assert unknown.exit_code == 2 and "Traceback" not in unknown.output
    assert store.jobs(case_id) == []
