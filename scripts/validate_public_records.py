"""Optional live no-account checks about an organization; no personal test targets."""
import argparse
import asyncio
import json
from pathlib import Path

from osint_framework.core.audit import AuditLog
from osint_framework.core.engine import Engine
from osint_framework.core.schema import QueryContext
from osint_framework.modules.public_records import public_record_modules


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--query", default="Wikimedia Foundation", help="Public reference organization name")
    args = parser.parse_args()
    audit = AuditLog(args.state)
    audit.accept_policy()
    context = QueryContext(query=args.query, input_type="name", purpose="Public reference organization connector validation",
                           authorized=True, max_pages=1, max_findings=3, max_requests=12)
    report = await Engine(audit).run(context, public_record_modules())
    result = {"query": context.query, "checked_at": report.created_at.isoformat(),
              "sources": [{"source": r.module, "status": r.status, "findings": len(r.findings), "message": r.message} for r in report.results]}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
