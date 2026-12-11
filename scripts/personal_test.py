"""Build a fresh fictional test workspace, then open the desktop there."""

import argparse
from datetime import datetime
from pathlib import Path

from osint_framework.personal_test import build_personal_test


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--no-desktop", action="store_true")
    args = parser.parse_args()
    directory = args.out or Path.cwd() / "personal-tests" / datetime.now().strftime("trial-%Y%m%d-%H%M%S-%f")
    manifest = build_personal_test(directory)
    print("Test guide: " + str(directory.resolve() / "index.html"), flush=True)
    print("Four fictional cases created offline. Choose a TEST case in the desktop.", flush=True)
    if not args.no_desktop:
        from osint_framework.desktop import launch
        raise SystemExit(launch(Path(manifest["state"]), Path(manifest["reports"])))


if __name__ == "__main__":
    main()
