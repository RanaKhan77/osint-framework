"""Read-only public GitHub metadata audit; never installs or executes upstream code."""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


async def main():
    rows = json.loads((ROOT / "src/osint_framework/data/research-projects.json").read_text(encoding="utf-8"))
    limit = asyncio.Semaphore(3)
    output = ROOT / "docs/repository-metadata-v011.json"
    previous = {r["repository"]: r for r in json.loads(output.read_text(encoding="utf-8"))["results"]} if output.exists() else {}
    async with httpx.AsyncClient(timeout=12, trust_env=False, follow_redirects=False, headers={"Accept": "application/vnd.github+json", "User-Agent": "OSINTFramework-repository-review"}) as client:
        async def review(row):
            if previous.get(row["repository"], {}).get("status") == "metadata retrieved":
                return previous[row["repository"]]
            async with limit:
                try:
                    response = await client.get("https://api.github.com/repos/" + row["repository"])
                    if response.status_code in {301, 302, 307, 308}:
                        destination = response.headers.get("Location", "")
                        if destination.startswith(("https://api.github.com/repos/", "https://api.github.com/repositories/")):
                            response = await client.get(destination)
                    if response.status_code != 200:
                        return {"repository": row["repository"], "status": "unverified", "http_status": response.status_code}
                    data = response.json()
                    return {"repository": row["repository"], "status": "metadata retrieved", "canonical_url": data.get("html_url"),
                            "stars": data.get("stargazers_count"), "archived": data.get("archived"), "disabled": data.get("disabled"),
                            "last_push": data.get("pushed_at"), "language": data.get("language"),
                            "declared_spdx": (data.get("license") or {}).get("spdx_id"), "default_branch": data.get("default_branch"),
                            "open_issues": data.get("open_issues_count"),
                            "limitations": "Metadata only; no code, dependency, license-text or accuracy audit. Stars do not establish quality."}
                except (httpx.HTTPError, ValueError):
                    return {"repository": row["repository"], "status": "unverified", "reason": "Public metadata request failed"}
        results = await asyncio.gather(*(review(row) for row in rows))
    output.write_text(json.dumps({"checked_at": datetime.now(timezone.utc).isoformat(), "results": results}, indent=2), encoding="utf-8")
    print(f"{sum(r['status'] == 'metadata retrieved' for r in results)}/{len(results)} metadata checks succeeded; {output}")


if __name__ == "__main__":
    asyncio.run(main())
