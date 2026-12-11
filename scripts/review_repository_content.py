"""Bounded read-only review of root license/dependency files for the existing 50-project register."""

import asyncio
import hashlib
import json
import re
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = {"pyproject.toml", "requirements.txt", "package.json", "go.mod", "cargo.toml", "setup.cfg", "setup.py", "composer.json", "gemfile"}


def summarize(path, raw):
    text = raw.decode("utf-8", errors="replace")
    name = path.casefold()
    result = {"path": path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if name.startswith(("license", "copying")):
        markers = [label for label, pattern in (("MIT", "Permission is hereby granted, free of charge"),
                   ("Apache-2.0", "Apache License"), ("GPL-family", "GNU GENERAL PUBLIC LICENSE"),
                   ("AGPL-family", "GNU AFFERO GENERAL PUBLIC LICENSE"), ("BSD-family", "Redistribution and use in source and binary forms"))
                   if pattern.casefold() in text.casefold()]
        result.update(kind="license text", detected_families=markers,
                      assessment="License text retrieved; exact grant, exceptions and redistribution obligations require project-specific review")
    elif name in MANIFESTS:
        dependencies = []
        try:
            if name == "pyproject.toml":
                data = tomllib.loads(text)
                dependencies += data.get("project", {}).get("dependencies", [])
                poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
                dependencies += [f"{key}: {value}" for key, value in poetry.items()]
            elif name in {"package.json", "composer.json"}:
                data = json.loads(text)
                dependencies += [f"{key}: {value}" for key, value in data.get("dependencies", data.get("require", {})).items()]
            elif name == "requirements.txt":
                dependencies = [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]
            elif name == "go.mod":
                dependencies = re.findall(r"(?m)^\s*(?:require\s+)?([^\s()]+\s+v[^\s]+)", text)
            elif name == "cargo.toml":
                dependencies = [f"{key}: {value}" for key, value in tomllib.loads(text).get("dependencies", {}).items()]
        except (ValueError, TypeError, AttributeError):
            result["parse_warning"] = "Manifest requires manual parsing; never executed"
        result.update(kind="dependency manifest", direct_dependencies=[str(d)[:250] for d in dependencies[:100]],
                      dependencies_truncated=len(dependencies) > 100,
                      assessment="Direct declaration inventory only; transitive resolution, vulnerabilities and native runtime are not audited")
    return result


async def main():
    register = json.loads((ROOT / "src/osint_framework/data/research-projects.json").read_text(encoding="utf-8"))
    output = ROOT / "docs/repository-content-review.json"
    previous = {r["repository"]: r for r in json.loads(output.read_text(encoding="utf-8"))["results"]} if output.exists() else {}
    semaphore = asyncio.Semaphore(3)
    async with httpx.AsyncClient(timeout=20, trust_env=False, follow_redirects=False, headers={"User-Agent": "OSINTFramework-review", "Accept": "application/vnd.github+json"}) as client:
        async def bounded(url, **kwargs):
            async with client.stream("GET", url, **kwargs) as response:
                response.raise_for_status()
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > 1_000_000:
                        raise ValueError("Upstream document exceeded 1 MB review limit")
            return bytes(raw)

        async def review(row):
            name = row["repository"]
            if previous.get(name, {}).get("status") == "root files reviewed":
                return previous[name]
            async with semaphore:
                result = {"repository": name, "checked_at": datetime.now(timezone.utc).isoformat(), "files": [],
                          "existing_decision": row["decision"], "execution": "No upstream code installed or executed"}
                metadata = row.get("upstream_metadata", {})
                canonical = metadata.get("canonical_url", row["url"]).removeprefix("https://github.com/")
                branch = metadata.get("default_branch") or "main"
                try:
                    listing = json.loads(await bounded("https://api.github.com/repos/" + canonical + "/contents", params={"ref": branch}))
                    if not isinstance(listing, list):
                        raise ValueError("Unexpected repository root format")
                    candidates = [item for item in listing if item.get("type") == "file" and
                                  (item["name"].casefold() in MANIFESTS or item["name"].casefold().startswith(("license", "copying")))][:12]
                    for item in candidates:
                        if item.get("size", 0) > 500_000:
                            result["files"].append({"path": item["path"], "status": "over review size limit"})
                            continue
                        url = "https://raw.githubusercontent.com/" + canonical + "/" + quote(branch, safe="") + "/" + quote(item["path"], safe="/")
                        if urlsplit(url).hostname != "raw.githubusercontent.com":
                            raise ValueError("Untrusted content destination")
                        raw = await bounded(url)
                        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                        if blob != item["sha"]:
                            raise ValueError("Upstream file changed during review; rerun against a stable revision")
                        result["files"].append({**summarize(item["name"], raw), "git_blob_sha": blob, "reference": item["html_url"]})
                    result.update(status="root files reviewed", scope="Root license and direct dependency declarations. Nested manifests, code paths and transitive packages remain outside this review.")
                    if not candidates:
                        result["scope"] += " No recognized root license/dependency file found; absence is not permission to redistribute."
                except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                    result.update(status="incomplete", reason=type(exc).__name__)
                print(name + ": " + result["status"], flush=True)
                return result
        results = await asyncio.gather(*(review(row) for row in register))
    output.write_text(json.dumps({"checked_at": datetime.now(timezone.utc).isoformat(), "results": results}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Reviewed {sum(r['status'] == 'root files reviewed' for r in results)}/{len(results)} repository roots", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
