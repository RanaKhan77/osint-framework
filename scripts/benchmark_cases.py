"""Measure synthetic case search time and Python allocation peaks; no network or user data."""

import argparse
import json
import tempfile
import time
import tracemalloc
from pathlib import Path

from osint_framework.analysis import search_evidence
from osint_framework.core.cases import CaseStore
from osint_framework.core.schema import Entity, Finding, ModuleResult, QueryContext, RunReport


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=250)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if not 1 <= args.runs <= 2000:
        parser.error("Choose 1–2000 synthetic reports")
    with tempfile.TemporaryDirectory(prefix="osint-case-benchmark-") as temp:
        state = Path(temp)
        store = CaseStore(state)
        case = store.create("Synthetic scale measurement")
        context = QueryContext(query="example.org", input_type="domain", purpose="Synthetic performance fixture", authorized=True)
        for index in range(args.runs):
            findings = [Finding(source="fixture", subject=context.entity,
                object=Entity(kind="domain", value=f"host-{index}-{j}.example.org"), relation="observed",
                evidence_url="https://example.org/", legal_basis="Synthetic fixture",
                metadata={"padding": "x" * 2048}) for j in range(8)]
            store.add(case, RunReport(run_id=f"fixture-{index:05d}", context=context,
                results=[ModuleResult(module="fixture", status="ok", findings=findings)], graph={}))
        tracemalloc.start()
        start = time.perf_counter()
        result = search_evidence(state, case, "host-", limit=50)
        elapsed = time.perf_counter() - start
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(result["matches"]) == min(50, args.runs * 8)
        summary = {"reports": args.runs, "findings": args.runs * 8,
            "database_bytes": store.path.stat().st_size, "search_seconds": round(elapsed, 3),
            "python_peak_bytes": peak, "matches_returned": len(result["matches"]),
            "truncated": result["truncated"],
            "scope": "Synthetic local SQLite filtered search only; Python allocations, not process RSS, encrypted cases or concurrent production load."}
    text = json.dumps(summary, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
