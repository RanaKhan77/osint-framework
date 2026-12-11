"""Publish the retrieved root-file review into the searchable repository register."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    report = json.loads((ROOT / "docs/repository-content-review.json").read_text(encoding="utf-8"))
    reviews = {row["repository"].casefold(): row for row in report["results"]}
    destination = ROOT / "src/osint_framework/data/research-projects.json"
    rows = json.loads(destination.read_text(encoding="utf-8"))
    for row in rows:
        review = reviews[row["repository"].casefold()]
        row["root_file_review"] = {key: review[key] for key in ("checked_at", "files", "status", "scope")}
        row["dependency_review"] = "Root dependency declarations inventoried with Git blob verification and SHA-256 digests. Nested manifests, transitive vulnerabilities and code security are not audited. See root_file_review."
    destination.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Published root-file review records for {len(rows)} projects; execution status unchanged.")


if __name__ == "__main__":
    main()
