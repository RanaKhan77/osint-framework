"""Explicit allowlist export: omit all free text and raw artifacts to avoid partial redaction."""

import hashlib
import json

from .assessment import review_case


def redacted_assessment(state, case_id):
    review = review_case(state, case_id)
    # Identifier substitutions in a whole report are insufficient: excerpts and notes can leak it.
    sources = {name: f"S{index + 1}" for index, name in enumerate(sorted({r["source"] for r in review["evidence"].values()}))}
    rows = [{"evidence": f"E{index + 1}", "source": sources[row["source"]], "review": row["review"],
             "confidence": row["confidence"], "handling_restrictions_present": bool(row["markings"])}
            for index, row in enumerate(review["evidence"].values())]
    body = {"schema_version": "redacted-research-summary-v1", "records": rows,
            "assessment_statuses": [a["status"] for a in review["assessments"]],
            "omitted": ["case identity", "identifiers", "URLs", "dates", "excerpts", "analyst text", "notes", "artifacts", "original evidence IDs"],
            "note": "Structural summary only. Review counts before sharing; redaction is not an anonymity guarantee."}
    body["export_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return body
