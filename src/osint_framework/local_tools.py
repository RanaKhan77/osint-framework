"""Desktop entry points to existing local archive and media commands."""

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

TOOLS = {
    "media-duplicates": ("Compare images in a local folder", "Compare up to 50 supplied images. Exact copies and visual-similarity candidates are separate; no upload or face matching."),
    "archive-review": ("Read preserved archive text", "Inspect a local WARC/WACZ without running captured scripts."),
    "archive-replay": ("Replay a captured archive", "Open a dedicated browser with external requests blocked. Uncaptured resources remain unavailable."),
    "inspect-media": ("Inspect an image", "Read selected metadata and image hashes. Metadata is not verified time, location or ownership."),
    "media-scenes": ("Extract video scene frames", "Save up to 12 scene-change candidates from the first 10 minutes. No upload or automatic location inference."),
    "media-source": ("Trace an exact media file", "Preview its fingerprint locally. Optionally search Wikimedia Commons using the SHA-1 hash; edited copies may not match."),
}


def tool_arguments(name, file, output=None, *, search=False):
    valid_input = Path(file).is_dir() if name == "media-duplicates" else Path(file).is_file()
    if name not in TOOLS or not valid_input:
        raise ValueError("Choose a supported local tool and an existing input file")
    arguments = ["-m", "osint_framework", name, str(Path(file).resolve())]
    if search:
        if name != "media-source":
            raise ValueError("Only the exact media source tool supports a public hash lookup")
        arguments.append("--search")
    if name == "media-scenes":
        if output is None or Path(output).exists():
            raise ValueError("Choose a new frame output directory")
        arguments.append(str(Path(output).resolve()))
    return arguments


class LocalToolsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Local archives and media")
        self.resize(900, 660)
        self.process = QProcess(self)
        self.process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        environment = QProcessEnvironment()
        for key, value in os.environ.items():
            if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA"}:
                environment.insert(key, value)
        environment.insert("PYTHONUTF8", "1")
        environment.insert("PYTHONPATH", str(Path(__file__).resolve().parents[1]))
        self.process.setProcessEnvironment(environment)
        self.process.setWorkingDirectory(str(Path.cwd()))
        self.process.readyReadStandardOutput.connect(self.read_output)
        self.process.finished.connect(self.completed)
        self.process.errorOccurred.connect(self.process_error)
        self.buffer = bytearray()
        self.cancelled = False
        layout = QVBoxLayout(self)
        self.choice = QComboBox()
        for name, (title, _) in TOOLS.items():
            self.choice.addItem(title, name)
        layout.addWidget(self.choice)
        self.description = QLabel()
        self.description.setWordWrap(True)
        layout.addWidget(self.description)
        row = QHBoxLayout()
        self.file = QLineEdit()
        self.file.setPlaceholderText("Choose a local archive, image or video")
        self.browse = QPushButton("Choose file")
        self.browse.clicked.connect(self.choose_file)
        row.addWidget(self.file, 1)
        row.addWidget(self.browse)
        layout.addLayout(row)
        self.search_check = QCheckBox("Search Wikimedia Commons — sends only the file hash, without uploading the file")
        self.search_check.setVisible(False)
        layout.addWidget(self.search_check)
        buttons = QHBoxLayout()
        self.run_button, self.cancel_button = QPushButton("Run local tool"), QPushButton("Cancel")
        self.run_button.clicked.connect(self.run_tool)
        self.cancel_button.clicked.connect(self.cancel)
        self.cancel_button.setEnabled(False)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.cancel_button)
        layout.addLayout(buttons)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)
        self.status = QLabel("Results are not automatically added to a case. Hash lookup requires the explicit search checkbox.")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.choice.currentIndexChanged.connect(self.selection_changed)
        self.description.setText(TOOLS[self.choice.currentData()][1])

    def selection_changed(self, _index):
        self.description.setText(TOOLS[self.choice.currentData()][1])
        self.search_check.setChecked(False)
        self.search_check.setVisible(self.choice.currentData() == "media-source")

    def choose_file(self):
        if self.choice.currentData() == "media-duplicates":
            directory = QFileDialog.getExistingDirectory(self, "Choose a folder containing up to 50 images")
            if directory:
                self.file.setText(directory)
            return
        file, _ = QFileDialog.getOpenFileName(self, "Choose a local evidence file")
        if file:
            self.file.setText(file)

    def run_tool(self):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            return
        name, output = self.choice.currentData(), None
        try:
            tool_arguments(name, self.file.text(), Path.cwd() / ("frames-" + uuid.uuid4().hex) if name == "media-scenes" else None)
            if name == "media-scenes":
                parent = QFileDialog.getExistingDirectory(self, "Choose where to save the new frame folder")
                if not parent:
                    return
                output = Path(parent) / ("scene-frames-" + uuid.uuid4().hex[:12])
            arguments = tool_arguments(name, self.file.text(), output, search=self.search_check.isChecked())
        except ValueError as exc:
            self.status.setText(str(exc))
            return
        self.buffer.clear()
        self.output.clear()
        self.cancelled = False
        self.set_busy(True)
        self.status.setText("Running locally… Close the replay browser to finish, or use Cancel." if name == "archive-replay" else "Processing the selected local file…")
        if name == "media-source" and self.search_check.isChecked():
            self.status.setText("Sending the file hash to Wikimedia Commons. The file stays on this workstation…")
        self.process.start(sys.executable, arguments)

    def set_busy(self, busy):
        for widget in (self.choice, self.file, self.browse, self.run_button, self.search_check):
            widget.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)

    def process_error(self, _error):
        if self.process.state() == QProcess.ProcessState.NotRunning:
            self.set_busy(False)
        self.status.setText("Local tool could not start; check its optional dependency setup.")

    def read_output(self):
        block = bytes(self.process.readAllStandardOutput())
        remaining = max(0, 500_000 - len(self.buffer))
        self.buffer.extend(block[:remaining])
        if len(block) > remaining:
            self.cancel()
            self.status.setText("Stopped: local tool exceeded its 500 KB display budget.")

    def completed(self, code, _status):
        self.read_output()
        text = self.buffer.decode("utf-8", errors="replace")
        try:
            text = json.dumps(json.loads(text), ensure_ascii=False, indent=2)
        except ValueError:
            pass
        self.output.setPlainText(text)
        self.set_busy(False)
        self.status.setText("Cancelled. A partial output folder may remain for inspection." if self.cancelled else
                            "Finished. Review these results before importing or citing them." if code == 0 else
                            "Tool stopped with an error. Review the message and optional dependency setup.")

    def cancel(self):
        if self.process.state() == QProcess.ProcessState.NotRunning:
            return
        self.cancelled = True
        pid = int(self.process.processId())
        if os.name == "nt" and pid:
            # Only the process started by this dialog and its child decoders/browser.
            try:
                subprocess.run([str(Path(os.environ["SYSTEMROOT"]) / "System32/taskkill.exe"), "/PID", str(pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, creationflags=0x08000000)
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.process.kill()

    def reject(self):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.cancel()
            self.status.setText("Cancelling. Close this window once the tool has stopped.")
            return
        super().reject()

    def closeEvent(self, event):  # noqa: N802
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.cancel()
            event.ignore()
        else:
            super().closeEvent(event)
