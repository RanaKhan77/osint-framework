import hashlib
import importlib.util
import io
import os
import time
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
from PySide6.QtCore import QProcess  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from osint_framework.local_tools import LocalToolsDialog, tool_arguments  # noqa: E402


def test_local_media_desktop_runs_existing_command_without_secret_environment(tmp_path, monkeypatch):
    from PIL import Image
    app = QApplication.instance() or QApplication([])
    monkeypatch.setenv("OSINT_VAULT_PASSPHRASE", "must-not-reach-local-media")
    file = tmp_path / "fixture.png"
    Image.new("RGB", (20, 12), "blue").save(file)
    dialog = LocalToolsDialog()
    dialog.choice.setCurrentIndex(dialog.choice.findData("inspect-media"))
    dialog.file.setText(str(file))
    assert not dialog.process.processEnvironment().contains("OSINT_VAULT_PASSPHRASE")
    dialog.run_tool()
    deadline = time.monotonic() + 20
    while dialog.process.state() != QProcess.ProcessState.NotRunning and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)
    app.processEvents()
    assert dialog.process.state() == QProcess.ProcessState.NotRunning
    assert '"width": 20' in dialog.output.toPlainText()
    assert dialog.run_button.isEnabled() and "Finished" in dialog.status.text()
    with pytest.raises(ValueError, match="supported"):
        tool_arguments("arbitrary-command", file)
    with pytest.raises(ValueError, match="new frame"):
        tool_arguments("media-scenes", file, tmp_path)
    dialog.close()


def test_archive_dependency_rebuild_changes_only_metadata_and_record():
    original = Path.cwd() / ".tools/archive-wheel/upstream.whl"
    if not original.exists():
        pytest.skip("Optional upstream archive dependency wheel not downloaded")
    spec = importlib.util.spec_from_file_location("archive_dependency_builder", Path.cwd() / "scripts/build_archive_dependency.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    raw = original.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == module.SHA256
    patched = module.rebuild(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as before, zipfile.ZipFile(io.BytesIO(patched)) as after:
        assert set(before.namelist()) == set(after.namelist())
        changed = {name for name in before.namelist() if before.read(name) != after.read(name)}
        assert changed == {"cdxj_indexer-1.4.6.dist-info/METADATA", "cdxj_indexer-1.4.6.dist-info/RECORD"}
    with pytest.raises(ValueError, match="checksum"):
        module.rebuild(raw + b"tamper")
