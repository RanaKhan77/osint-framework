"""Release version consistency.

The release version is declared in three places: ``osint_framework.__version__``,
``[project].version`` in ``pyproject.toml``, and the top-level ``version:`` in
``CITATION.cff``. They currently agree, but nothing pins them together, so a
future release could bump one and ship the others stale. This test is offline,
read-only, and uses only the standard library plus the installed package.
"""

import tomllib
from pathlib import Path

from osint_framework import __version__

ROOT = Path(__file__).resolve().parents[1]


def _pyproject_version() -> str:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def _citation_version() -> str:
    # Top-level YAML key only; nested keys are indented, so a startswith match
    # cannot pick them up by accident.
    for line in (ROOT / "CITATION.cff").read_text(encoding="utf-8").splitlines():
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip().strip("\"'")
    raise AssertionError("CITATION.cff has no top-level 'version:' declaration")


def test_release_version_declarations_agree():
    pyproject_version = _pyproject_version()
    citation_version = _citation_version()

    assert pyproject_version == citation_version == __version__, (
        "release version declarations drifted: "
        f"package={__version__} pyproject={pyproject_version} citation={citation_version}; "
        "update all three together on release"
    )
