import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from osint_framework.core.audit import AuditLog  # noqa: E402
from osint_framework.workbench import WorkbenchWindow, synthetic_case  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(app, tmp_path):
    value = WorkbenchWindow(tmp_path / "state", tmp_path / "out")
    yield value
    if value._job:
        value._job.cancel_event.set()
        assert value._job.wait(10_000)
        app.processEvents()
    value.close()
    app.processEvents()


def wait_job(app, window):
    deadline = time.monotonic() + 10
    while window._job and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.005)
    assert window._job is None


def test_guided_modes_do_not_require_a_file_and_deep_requires_domain(window):
    window.query_input.setText("example.org")
    window.purpose_input.setText("Synthetic guided workflow")
    window.authorized_check.setChecked(True)
    window.mode_combo.setCurrentIndex(window.mode_combo.findData("research"))
    context, _ = window.build_request()
    assert context.input_type == "domain" and not window.file_input.isEnabled()
    selected = {window.source_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(window.source_list.count())
                if window.source_list.item(i).checkState() == Qt.CheckState.Checked}
    assert {"archive_urls", "github_repositories"} <= selected
    assert not window.select_free_button.isEnabled() and not window.select_ready_button.isEnabled()
    window.mode_combo.setCurrentIndex(window.mode_combo.findData("deep_research"))
    context, _ = window.build_request()
    assert context.input_type == "domain"
    window.query_input.setText("+12025550123")
    with pytest.raises(ValueError, match="requires a domain"):
        window.build_request()


def test_universal_type_selection_and_authorization(window):
    assert [window.tabs.tabText(i) for i in range(window.tabs.count())] == [
        "Investigate", "Case evidence and graph", "Sources and credentials", "Jobs and schedules", "Reviewed follow-ups", "Case plan", "Home", "Reports"]
    assert window.tabs.currentIndex() == 6
    window._start_guided()
    assert window.tabs.currentIndex() == 0 and window.mode_combo.currentData() == "research"
    for kind, expected in (("phone", "phone_local"), ("domain", "dns"), ("email", "hibp"), ("url", "scrapy_pages"), ("ip", "rdap"), ("username", "github"), ("name", "brave")):
        window.type_combo.setCurrentText(kind)
        names = [window.source_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(window.source_list.count())]
        assert expected in names
    window._submit()
    assert "authorization" in window.message.text()
    assert not (window.state_dir / "audit.sqlite3").exists()


def test_blank_purpose_has_actionable_message_and_starts_no_job(window):
    window.authorized_check.setChecked(True)
    window.query_input.setText("example.org")
    window.purpose_input.setText("")
    window._submit()
    assert "at least 8 characters" in window.message.text()
    assert "QueryContext" not in window.message.text()
    assert window.tabs.currentIndex() == 0 and window._job is None


def test_case_plan_preview_save_queue_and_case_switch(window):
    from osint_framework.case_plans import CasePlans
    window.plan_seeds.setPlainText("phone:+12025550123\nemail:hello@example.org")
    window.plan_purpose.setText("Synthetic desktop plan")
    window._preview_case_plan()
    assert "authorization" in window.message.text()
    window.plan_authorized.setChecked(True)
    window._preview_case_plan()
    assert "Total HTTP budget: 100" in window.plan_preview.toPlainText()
    assert "Selected: phone_local" in window.plan_preview.toPlainText()
    case = window.store.create("Desktop plan case")
    window._refresh_cases(case)
    window._save_case_plan()
    assert window.plan_combo.count() == 1
    assert "draft" in window.plan_combo.currentText()
    window._queue_case_plan()
    window._queue_case_plan()
    assert len(CasePlans(window.state_dir).jobs(case)) == 2
    assert "2 jobs" in window.message.text()
    other = window.store.create("Separate empty case")
    window._refresh_cases(other)
    assert window.plan_combo.count() == 0 and not window.plan_preview.toPlainText()


def test_synthetic_case_graph_reviews_and_pivot_without_network(window):
    outcome = synthetic_case(window.state_dir, window.out_dir)
    window._completed(outcome)
    assert len(window.store.reports(outcome.case_id)) == 2
    assert window.evidence_table.rowCount() >= 5
    assert window.graph.scene().items()
    window.evidence_table.setCurrentCell(0, 0)
    assert "Confidence:" in window.details.toPlainText()
    window.review_combo.setCurrentText("rejected")
    window.review_reason.setText("Synthetic review example")
    window._review()
    assert any(r["review"]["decision"] == "rejected" for r in window.store.evidence(outcome.case_id))
    window._graph_selected("domain", "example.org")
    window._pivot()
    assert window.query_input.text() == "example.org"
    assert not window.authorized_check.isChecked() and window._job is None
    assert not (window.state_dir / "audit.sqlite3").exists()


def test_local_phone_run_saves_case_and_no_secret(app, window):
    window.query_input.setText("+1 (202) 555-0123")
    window.type_combo.setCurrentText("phone")
    window.purpose_input.setText("Synthetic phone workflow")
    window.authorized_check.setChecked(True)
    window.secrets["BRAVE_SEARCH_API_KEY"] = "never-persist-this-value"
    window._submit()
    assert window._job is not None
    wait_job(app, window)
    assert window._outcome.report.results[0].status == "ok"
    assert AuditLog(window.state_dir).verify()[0]
    assert "never-persist-this-value" not in window._outcome.report.model_dump_json()
    assert window.query_form.isEnabled()


def test_source_credentials_stay_session_only_and_refresh_setup(window):
    window.key_combo.setCurrentText("BRAVE_SEARCH_API_KEY")
    window.key_value.setText("example-session-key")
    window._set_key()
    assert window.secrets["BRAVE_SEARCH_API_KEY"] == "example-session-key"
    assert window.key_value.text() == ""
    assert "example-session-key" not in window.message.text()
    window._clear_keys()
    assert not window.secrets


def test_import_ui_records_fixture_without_provider_calls(app, window):
    from pathlib import Path
    window.query_input.setText("example.org")
    window.type_combo.setCurrentText("domain")
    window.purpose_input.setText("Synthetic import workflow")
    window.authorized_check.setChecked(True)
    window.mode_combo.setCurrentIndex(1)
    window.import_combo.setCurrentText("amass")
    window.file_input.setText(str(Path(__file__).resolve().parents[1] / "examples" / "amass-names.txt"))
    window._submit()
    wait_job(app, window)
    assert window._outcome.report.results[0].module == "import:amass"
    assert len(window._outcome.report.results[0].findings) == 3


def test_case_notes_persist_and_are_html_escaped(window):
    outcome = synthetic_case(window.state_dir, window.out_dir)
    window._completed(outcome)
    window.note_input.setText('<img src="https://example.org/tracker"> synthetic note')
    window._note()
    report = window.store.combined(outcome.case_id)
    from osint_framework.report import write_report
    html = write_report(report, window.out_dir / "combined")["html"].read_text(encoding="utf-8")
    assert "&lt;img" in html and '<img src="https://example.org/tracker">' not in html


def test_free_selection_and_desktop_queue_roundtrip(app, window):
    window.case_title.setText("Synthetic queued case")
    window._create_case()
    window.query_input.setText("+12025550123")
    window.type_combo.setCurrentText("phone")
    window.purpose_input.setText("Synthetic queue workflow")
    window._select_free()
    window.authorized_check.setChecked(True)
    assert window.build_request()[1] == ["phone_local"]
    window.repeat_count.setValue(2)
    window._enqueue()
    assert len(window.queue_rows) == 1 and window.queue_rows[0]["status"] == "queued"
    assert not window.authorized_check.isChecked()
    window._process_job()
    wait_job(app, window)
    assert {row["status"] for row in window.queue_rows} == {"succeeded", "queued"}
    window._analyze()
    assert '"unique_evidence"' in window.details.toPlainText()


def test_desktop_unlock_prompt_accepts_passphrase(app, tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from osint_framework import desktop
    from osint_framework.core.vault import _KEYS, Vault
    Vault.initialize(tmp_path, "synthetic desktop password")
    _KEYS.clear()
    monkeypatch.delenv("OSINT_VAULT_PASSPHRASE", raising=False)
    monkeypatch.setattr(desktop.QInputDialog, "getText", lambda *args: ("synthetic desktop password", True))
    monkeypatch.setattr(desktop.QApplication, "exec", lambda self: 0)
    class FakeWindow:
        def __init__(self, state, out):
            assert Vault(state).enabled
        def show(self):
            pass
    monkeypatch.setattr(desktop, "PhoneWindow", FakeWindow)
    assert desktop.launch(tmp_path, tmp_path / "out", phone_only=True) == 0

def test_followup_ui_requires_reason_and_queues_only_after_approval(window):
    from osint_framework.followups import Followups
    outcome = synthetic_case(window.state_dir, window.out_dir)
    window._completed(outcome)
    window._propose_followups()
    assert window.followup_rows
    store = Followups(window.state_dir)
    assert not store.jobs(outcome.case_id)
    window.followup_table.selectRow(0)
    window._review_followup(True)
    assert not store.jobs(outcome.case_id)
    assert 'reason' in window.message.text()
    window.followup_reason.setText('Authorized synthetic follow-up')
    window._review_followup(True)
    assert len(store.jobs(outcome.case_id)) == 1


def test_research_workspace_previews_offline_phone_and_guided_layout(window):
    window._start_guided()
    window.query_input.setText("+12025550123")
    window.type_combo.setCurrentText("phone")
    assert "0 online" in window.coverage_label.text()
    assert "No online discovery" in window.research_preview.toPlainText()
    assert not window.advanced_toggle.isChecked()
    assert window.profile_combo.currentData() == "quick"


def test_desktop_cited_assessment_case_switch_and_activity(window):
    from osint_framework.assessment import answers
    outcome = synthetic_case(window.state_dir, window.out_dir)
    window._completed(outcome)
    window.evidence_table.selectRow(0)
    selected = window._selected_row()["finding"].id
    window.tabs.setCurrentIndex(7)
    window.answer_question.setText("What does this synthetic evidence establish?")
    window.answer_text.setPlainText("The fixture records an invented observation for testing.")
    window._cite_selected(False)
    assert window.answer_support.text() == selected
    window.answer_status.setCurrentIndex(window.answer_status.findData("supported"))
    window._save_assessment()
    assert answers(window.state_dir, outcome.case_id)[0]["supporting"] == [selected]
    assert "fixture records" in window.assessment_view.toPlainText()
    other = window.store.create("Another synthetic case")
    window._refresh_cases(other)
    assert not window.answer_support.text() and not window.answer_question.text()
    assert selected not in window.assessment_view.toPlainText()
    event = {"run_id": "test", "source": "fixture", "status": "running", "findings": 0, "elapsed_ms": 0, "total": 1}
    window._activity_event(event)
    window._activity_event({**event, "status": "empty", "elapsed_ms": 50})
    assert window.activity_table.rowCount() == 1 and window.progress.value() == 1
    assert "No matches" in window.activity_table.item(0, 1).text()


def test_command_preview_and_research_desk(window, app, monkeypatch):
    from PySide6.QtWidgets import QDialog, QGraphicsView, QPushButton, QTabWidget

    from osint_framework.review_ledger import record_entry
    window.command_input.setText("plan example.org | Which publications are available?")
    window._command()
    assert window.query_input.text() == "example.org" and window.preview_toggle.isChecked()
    assert "No collection started" in window.message.text()
    assert window.playbook_combo.currentData() == "organization"
    outcome = synthetic_case(window.state_dir, window.out_dir)
    window._completed(outcome)
    finding = next(r["finding"] for r in window.store.evidence(outcome.case_id) if r["finding"].subject.kind == "domain")
    record_entry(window.state_dir, outcome.case_id, {"kind": "geographic", "text": "Synthetic organizational geographic context", "evidence_ids": [finding.id], "latitude": 0, "longitude": 0})
    def inspect(dialog):
        dialog.show()
        app.processEvents()
        tabs = dialog.findChild(QTabWidget)
        assert tabs.count() == 5
        button = next(b for b in dialog.findChildren(QPushButton) if "coordinate plot" in b.text())
        button.click()
        assert dialog.findChild(QGraphicsView).scene().items()
        dialog.close()
        return 0
    monkeypatch.setattr(QDialog, "exec", inspect)
    window.command_input.setText("What does this case establish?")
    window._command()
