import asyncio

import httpx
import pytest
from test_http import FakeLimiter
from test_webpage import FakeHTTP, context

from osint_framework.checkpoints import CollectionCheckpoint
from osint_framework.core.cases import CaseStore
from osint_framework.core.http import HttpClient, SourceSkipped
from osint_framework.modules.extraction_pages import ExtractionPagesModule
from osint_framework.modules.scrapy_pages import ScrapyPagesModule
from osint_framework.modules.webpage import WebpageModule


@pytest.mark.parametrize("module", [WebpageModule(), ScrapyPagesModule(), ExtractionPagesModule("structured"), ExtractionPagesModule("scrapling"), ExtractionPagesModule("trafilatura")])
async def test_resume_keeps_completed_pages_and_observation_dates(tmp_path, module):
    dependency = {"scrapy_pages": "scrapy", "scrapling_pages": "scrapling", "trafilatura_pages": "trafilatura"}.get(module.spec.name)
    if dependency:
        pytest.importorskip(dependency)
    ctx = context(max_pages=3)
    case = CaseStore(tmp_path).create("Synthetic crawl recovery")
    cp = CollectionCheckpoint(tmp_path, case, "job", ctx, [module.spec.name])
    http = FakeHTTP({"https://example.com/robots.txt": None,
                     "https://example.com/": '<a href="/child">Child</a>',
                     "https://example.com/child": RuntimeError("simulated process crash")})
    http.checkpoint = cp
    with pytest.raises(RuntimeError, match="crash"):
        await module.run(ctx, http)
    saved = cp.data["frontiers"][module.spec.name]
    assert saved["pending"] == ["https://example.com/child"] and saved["visited"] == 1
    old = saved["findings"]
    http = FakeHTTP({"https://example.com/robots.txt": None, "https://example.com/child": "<title>Child</title>"})
    http.checkpoint = CollectionCheckpoint(tmp_path, case, "job", ctx, [module.spec.name])
    findings = await module.run(ctx, http)
    assert [f.model_dump(mode="json") for f in findings[:len(old)]] == old
    assert [u for u, _ in http.calls] == ["https://example.com/robots.txt", "https://example.com/child"]
    assert not http.checkpoint.data["frontiers"][module.spec.name]["pending"]


async def test_cancelled_crawl_rechecks_changed_robots(tmp_path):
    ctx = context()
    case = CaseStore(tmp_path).create("Synthetic changed access")
    cp = CollectionCheckpoint(tmp_path, case, "job", ctx, ["webpage"])
    class Interrupted(FakeHTTP):
        async def get_text(self, url, **kwargs):
            if url.endswith("/child"):
                raise asyncio.CancelledError()
            return await super().get_text(url, **kwargs)
    http = Interrupted({"https://example.com/robots.txt": None, "https://example.com/": '<a href="/child">Child</a>'})
    http.checkpoint = cp
    with pytest.raises(asyncio.CancelledError):
        await WebpageModule().run(ctx, http)
    http = FakeHTTP({"https://example.com/robots.txt": "User-agent: *\nDisallow: /child"})
    http.checkpoint = CollectionCheckpoint(tmp_path, case, "job", ctx, ["webpage"])
    findings = await WebpageModule().run(ctx, http)
    assert len(http.calls) == 1
    assert not any(f.subject.value.endswith("/child") for f in findings)


async def test_robots_not_restored_from_persistent_cache(tmp_path, monkeypatch):
    ctx = context(max_requests=2)
    case = CaseStore(tmp_path).create("Robots refresh test")
    async def resolve(_):
        return "93.184.216.34"
    monkeypatch.setattr("osint_framework.core.http.public_address", resolve)
    calls = []
    def respond(request):
        calls.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /")
    for _ in range(2):
        cp = CollectionCheckpoint(tmp_path, case, "job", ctx, ["webpage"])
        async with HttpClient(FakeLimiter(), httpx.AsyncClient(transport=httpx.MockTransport(respond)), checkpoint=cp) as client:
            await client.get_text("https://example.com/robots.txt", source="webpage", pinned=True, rate_limit_per_min=6, allowed_content_types=("text/plain",))
    assert len(calls) == 2 and cp.data["requests"] == 2 and not cp.data["pages"]
    with pytest.raises(SourceSkipped, match="budget"):
        cp.reserve_request()
