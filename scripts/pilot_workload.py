"""Short synthetic ASGI/SQLite concurrency probe, not a production capacity benchmark."""

import argparse
import json
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from osint_framework.core.audit import AuditLog
from osint_framework.team import TeamStore, create_app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="osint-pilot-") as directory:
        state = Path(directory)
        AuditLog(state).accept_policy()
        store = TeamStore(state)
        case = store.create("Synthetic concurrency case")
        tokens = []
        for index in range(3):
            name = f"synthetic-worker-{index}"
            tokens.append(store.issue_token(name, "analyst"))
            store.grant(name, case)
        app = create_app(state, trusted_hosts=["testserver"])

        def workload(token):
            samples = []
            with TestClient(app) as client:
                headers = {"Authorization": "Bearer " + token}
                for index in range(30):
                    started = time.monotonic()
                    if index % 3 == 0:
                        result = client.post(f"/cases/{case}/review-log", headers=headers,
                            json={"kind": "notebook", "text": f"Synthetic concurrency annotation {index}"})
                        expected = 201
                    else:
                        result = client.get(f"/cases/{case}/assessment", headers=headers)
                        expected = 200
                    samples.append({"seconds": time.monotonic() - started, "passed": result.status_code == expected})
                    time.sleep(1)
            return samples

        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=3) as executor:
            batches = list(executor.map(workload, tokens))
        samples = [row for batch in batches for row in batch]
        values = sorted(row["seconds"] for row in samples)
        report = {"passed": all(row["passed"] for row in samples), "requests": len(samples), "failures": sum(not r["passed"] for r in samples),
                  "concurrent_clients": 3, "elapsed_seconds": time.monotonic() - started,
                  "median_ms": statistics.median(values) * 1000, "p95_ms": values[int(len(values) * .95) - 1] * 1000,
                  "audit_valid": AuditLog(state).verify()[0],
                  "scope": "Thirty paced iterations per client, local ASGI TestClient and SQLite, synthetic notes and assessments. No HTTP/TLS, PostgreSQL, IdP, provider or sustained production-load validation."}
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        if not report["passed"] or not report["audit_valid"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
