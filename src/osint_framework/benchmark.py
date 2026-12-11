"""Offline labelled adapter evaluation. Scores never measure real-world identity accuracy."""

import hashlib
import json
import tempfile
from pathlib import Path

from .core.schema import Entity, QueryContext
from .integrations.imports import ImportValidationError, parse_import


def evaluate(dataset=None):
    path = Path(dataset) if dataset else Path(__file__).parent / "data" / "benchmark-v1.json"
    with path.open("rb") as stream:
        raw = stream.read(5_000_001)
    if len(raw) > 5_000_000:
        raise ValueError("Benchmark manifest exceeds 5 MB")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("format") != "osint-labelled-imports-v1" or not isinstance(data.get("cases"), list) or not 1 <= len(data["cases"]) <= 200:
        raise ValueError("Expected osint-labelled-imports-v1 with 1–200 labelled cases")
    results, ids = [], set()
    with tempfile.TemporaryDirectory(prefix="osint-benchmark-") as temp:
        for case in data["cases"]:
            if not isinstance(case, dict) or not all(isinstance(case.get(key), str) for key in ("id", "tool", "content", "query", "input_type")) or not isinstance(case.get("expected"), list) or type(case.get("expect_rejection", False)) is not bool:
                raise ValueError("Each benchmark case needs id/tool/content/query/input_type strings, an expected list and an optional boolean expect_rejection")
            if not isinstance(case.get("id"), str) or case["id"] in ids:
                raise ValueError("Benchmark IDs must be unique strings")
            ids.add(case["id"])
            content = case["content"].encode("utf-8")
            if len(content) > 1_000_000:
                raise ValueError("Benchmark input exceeds 1 MB")
            file = Path(temp) / "input.txt"
            file.write_bytes(content)
            context = QueryContext(query=case["query"], input_type=case["input_type"], purpose="Offline labelled benchmark", authorized=True)
            expected = {Entity.model_validate(item).id for item in case["expected"]}
            predicted, error = set(), None
            try:
                predicted = {finding.object.id for finding in parse_import(case["tool"], file, context)}
            except ImportValidationError:
                error = "ImportValidationError"
            rejection_ok = bool(error) == bool(case.get("expect_rejection", False))
            tp, fp, fn = len(predicted & expected), len(predicted - expected), len(expected - predicted)
            results.append({"id": case["id"], "tool": case["tool"], "input_sha256": hashlib.sha256(content).hexdigest(),
                "tp": tp, "fp": fp, "fn": fn, "rejection_correct": rejection_ok,
                "passed": fp == fn == 0 and rejection_ok, "error": error})
    tp, fp, fn = (sum(row[key] for row in results) for key in ("tp", "fp", "fn"))
    return {"dataset": data.get("name", path.name), "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        "cases": results, "passed": all(row["passed"] for row in results),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        "tp": tp, "fp": fp, "fn": fn,
        "scope": "Labelled import extraction only. This does not measure internet coverage, source truth or real-world identity accuracy."}
