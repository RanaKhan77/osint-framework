"""Read-only deployment probes; tokens are never emitted or sent across redirects."""

import asyncio
import statistics
import time
from urllib.parse import urlsplit

import httpx


async def check_deployment(base_url, token, *, transport=None):
    url = urlsplit(base_url)
    if url.username or url.password or url.query or url.fragment or url.path not in {"", "/"}:
        raise ValueError("Use a service origin without credentials, path, query or fragment")
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"127.0.0.1", "localhost", "::1"}):
        raise ValueError("Deployment probes require HTTPS or explicit loopback HTTP")
    if not token:
        raise ValueError("Set OSINT_ACCEPTANCE_TOKEN to an existing service token")
    probes = [("health", "/health", {}, 200), ("anonymous_denied", "/cases", {}, 401),
              ("invalid_token_denied", "/cases", {"Authorization": "Bearer invalid-test-token"}, 401),
              ("authenticated_access", "/cases", {"Authorization": "Bearer " + token}, 200),
              ("browser_origin_denied", "/health", {"Origin": "https://example.invalid"}, 403)]
    results = []
    async with httpx.AsyncClient(base_url=base_url, transport=transport, follow_redirects=False, trust_env=False, timeout=10) as client:
        for name, path, headers, expected in probes:
            try:
                async with client.stream("GET", path, headers=headers) as response:
                    # Only status is examined; case bodies are not retained or logged.
                    results.append({"probe": name, "status": response.status_code, "expected": expected,
                                    "passed": response.status_code == expected})
            except httpx.HTTPError:
                results.append({"probe": name, "passed": False, "error": "Transport or TLS failure"})
    return {"passed": all(row["passed"] for row in results), "probes": results,
            "scope": "Read-only HTTP/TLS/auth acceptance. Does not certify OIDC configuration, backups, OpenCTI or production load."}


async def check_http_workload(base_url, token, *, requests=60, concurrency=3, pace=1.7, transport=None):
    """A bounded, read-only workload; existing server throttles and TLS validation stay enabled."""
    if type(requests) is not int or not 1 <= requests <= 100 or type(concurrency) is not int or not 1 <= concurrency <= 4:
        raise ValueError("Use 1–100 requests and 1–4 concurrent clients")
    if not isinstance(pace, (int, float)) or not 0 <= pace <= 3:
        raise ValueError("Pacing must be between zero and three seconds")
    preflight = await check_deployment(base_url, token, transport=transport)
    if not preflight["passed"]:
        return {"passed": False, "preflight": preflight, "requests": 0, "reason": "Authentication or origin checks failed; workload not started"}
    samples = []
    started = time.monotonic()
    async with httpx.AsyncClient(base_url=base_url, transport=transport, follow_redirects=False, trust_env=False, timeout=10,
                                 limits=httpx.Limits(max_connections=concurrency)) as client:
        async def worker(index):
            for _ in range(index, requests, concurrency):
                tick = time.monotonic()
                try:
                    async with client.stream("GET", "/cases", headers={"Authorization": "Bearer " + token}) as response:
                        samples.append({"status": response.status_code, "seconds": time.monotonic() - tick})
                except httpx.HTTPError:
                    samples.append({"status": None, "seconds": time.monotonic() - tick})
                await asyncio.sleep(pace)
        await asyncio.gather(*(worker(i) for i in range(concurrency)))
    durations = sorted(s["seconds"] for s in samples)
    counts = {str(status): sum(s["status"] == status for s in samples) for status in {s["status"] for s in samples}}
    return {"passed": all(s["status"] == 200 for s in samples), "preflight": preflight,
            "requests": len(samples), "concurrent_clients": concurrency, "status_counts": counts,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "median_ms": round(statistics.median(durations) * 1000, 2), "p95_ms": round(durations[max(0, int(len(durations) * .95) - 1)] * 1000, 2),
            "scope": "Bounded authenticated GET /cases over the selected transport. No case bodies or tokens retained. Not sustained production capacity, OIDC/MFA, write contention or recovery certification."}
