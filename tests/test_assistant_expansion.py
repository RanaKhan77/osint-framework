import asyncio
import json
import threading

import httpx
import pytest
from test_research_workspace import case_with_evidence

from osint_framework.assistant import local_assist, model_packet, validate_research_reply


@pytest.mark.parametrize("info", [
    {"remote_model": "remote", "details": {"format": "gguf"}, "model_info": {"name": "fixture"}},
    {"remote_host": "https://example.invalid", "details": {"format": "gguf"}, "model_info": {"name": "fixture"}},
    {"details": {"format": "gguf"}}, {},
])
async def test_remote_or_unverified_models_receive_no_case_evidence(tmp_path, info):
    _, case, _ = case_with_evidence(tmp_path)
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(200, json=info)
    with pytest.raises(ValueError, match="locally stored"):
        await local_assist(tmp_path, case, "What supports the publication?", "fixture", transport=httpx.MockTransport(handler))
    assert len(requests) == 1 and requests[0].url.path == "/api/show"
    assert json.loads(requests[0].content) == {"model": "fixture"}


async def test_local_cancellation_closes_an_inflight_request(tmp_path):
    _, case, _ = case_with_evidence(tmp_path)
    cancelled, started, stopped = threading.Event(), asyncio.Event(), asyncio.Event()
    async def handler(request):
        started.set()
        try:
            await asyncio.sleep(60)
        finally:
            stopped.set()
    task = asyncio.create_task(local_assist(tmp_path, case, "What supports the publication?", "fixture",
        transport=httpx.MockTransport(handler), cancel_event=cancelled))
    await asyncio.wait_for(started.wait(), 2)
    cancelled.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)
    assert stopped.is_set()


def test_reasoning_does_not_turn_valid_citations_into_verified_claims(tmp_path):
    _, case, _ = case_with_evidence(tmp_path)
    packet = model_packet(tmp_path, case, "What supports the publication?")
    row = packet["evidence"][0]
    reply = {"selections": [{"evidence_id": row["id"], "quote": row["excerpt"]}], "next_step": "seek_counterevidence",
             "interpretations": [{"text": "A tentative synthetic interpretation", "evidence_ids": [row["id"]],
                 "counterevidence_ids": [], "uncertainty": "The fixture is not real-world validation"}]}
    valid = validate_research_reply(reply, packet)
    assert valid["review_required"] and not valid["semantic_support_verified"] and valid["automatic_actions"] == 0
    reply["selections"] = []
    valid = validate_research_reply(reply, packet)
    assert valid["citation_context"][0]["excerpt"] == row["excerpt"]
    reply["selections"] = [{"evidence_id": row["id"], "quote": row["excerpt"]}]
    reply["interpretations"][0]["counterevidence_ids"] = ["other-case"]
    with pytest.raises(ValueError, match="out-of-case"):
        validate_research_reply(reply, packet)
    reply["interpretations"][0]["counterevidence_ids"] = []
    reply["selections"][0]["quote"] = "An invented quotation"
    with pytest.raises(ValueError, match="unsupported"):
        validate_research_reply(reply, packet)
