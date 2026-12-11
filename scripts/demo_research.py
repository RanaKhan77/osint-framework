"""Render the research workspace using synthetic fixtures only."""

import os
import tempfile
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtGui import QFont, QFontDatabase  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from osint_framework.assessment import save_answer  # noqa: E402
from osint_framework.workbench import WorkbenchWindow, synthetic_case  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def main():
    out = ROOT / "demo-report" / "research-workspace"
    out.mkdir(parents=True, exist_ok=True)
    app = QApplication.instance() or QApplication([])
    if os.name == "nt":
        for name in ("segoeui.ttf", "segoeuib.ttf", "seguisb.ttf", "seguisym.ttf"):
            path = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts" / name
            if path.is_file():
                QFontDatabase.addApplicationFont(str(path))
    app.setFont(QFont("Segoe UI", 10))
    with tempfile.TemporaryDirectory(prefix="osint-research-preview-") as temporary:
        window = WorkbenchWindow(Path(temporary) / "state", Path(temporary) / "reports")
        window.show()
        app.processEvents()
        window.grab().save(str(out / "home.png"))
        window._start_guided()
        window.query_input.setText("example.org")
        window.question_input.setText("Which public sources establish this organization's web presence?")
        window.playbook_combo.setCurrentIndex(window.playbook_combo.findData("organization"))
        window.purpose_input.setText("Synthetic organization research demonstration")
        app.processEvents()
        window.grab().save(str(out / "research.png"))
        window.preview_toggle.setChecked(True)
        app.processEvents()
        window.grab().save(str(out / "plan.png"))
        window.expansion_toggle.setChecked(True)
        window.topic_checks["documents"].setChecked(True)
        window.search_terms_input.setText("annual report; partenariat")
        app.processEvents()
        window.grab().save(str(out / "combined-plan.png"))
        window.expansion_toggle.setChecked(False)
        outcome = synthetic_case(window.state_dir, window.out_dir)
        window._completed(outcome)
        finding = next(r["finding"] for r in window.store.evidence(outcome.case_id) if r["finding"].subject.kind == "domain")
        save_answer(window.state_dir, outcome.case_id, {"question": "What does the synthetic website publish?",
            "assessment": "The fixture records this publication. It is invented demonstration evidence, not a real-world finding.",
            "status": "supported", "supporting": [finding.id]})
        window.tabs.setCurrentIndex(7)
        app.processEvents()
        window.grab().save(str(out / "assessment.png"))
        window.tabs.setCurrentIndex(1)
        window.evidence_table.selectRow(0)
        app.processEvents()
        window.grab().save(str(out / "evidence.png"))
        def capture_desk():
            from PySide6.QtWidgets import QDialog
            dialog = window.findChildren(QDialog)[-1]
            dialog.grab().save(str(out / "research-desk.png"))
            dialog.accept()
        QTimer.singleShot(200, capture_desk)
        window.command_input.setText("What does the synthetic website publish?")
        window._command()
        window.close()
    print("Synthetic workspace previews: " + str(out))


if __name__ == "__main__":
    main()
