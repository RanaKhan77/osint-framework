"""Create an isolated, repeatable user trial with fictional evidence and expected outcomes."""

import asyncio
import html
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .assessment import save_answer
from .core.audit import AuditLog
from .core.cases import CaseStore
from .core.correlator import correlate
from .core.schema import Entity, Finding, ModuleResult, QueryContext, RunReport
from .documents import import_document
from .modules.native import PhoneLocalModule
from .planning import plan_research
from .review_ledger import record_entry
from .workflow import investigate, save_outcome


async def create_personal_test(directory):
    root = Path(directory).resolve()
    root.mkdir(parents=True, exist_ok=False)
    state, reports = root / "state", root / "reports"
    AuditLog(state).accept_policy()
    store = CaseStore(state)
    scenarios = []

    def context(query="example.org", kind="domain"):
        return QueryContext(query=query, input_type=kind, purpose="Fictional personal acceptance test", authorized=True)

    def fixture(subject, relation, kind, value, url, excerpt, at="2024-01-01T00:00:00+00:00"):
        return Finding(source="synthetic_fixture", subject=subject, relation=relation,
            object=Entity(kind=kind, value=value), evidence_url=url, confidence="tentative",
            observed_at=datetime.fromisoformat(at), legal_basis="Invented test evidence; no online collection",
            metadata={"synthetic": True, "excerpt": excerpt})

    def save(title, ctx, findings, expected):
        case_id = store.create("TEST · " + title)
        report = RunReport(run_id="personal-test-" + uuid.uuid4().hex, context=ctx,
            results=[ModuleResult(module="synthetic_fixture", status="ok", findings=findings)],
            graph=correlate(findings), coverage={"http_requests": 0, "research_plan": plan_research(ctx, sources=[])},
            notes=["SYNTHETIC: invented observations, not facts about the referenced example domains."])
        outcome = save_outcome(report, state, reports, case_id)
        scenarios.append({"case_id": case_id, "title": title, "expected": expected,
                          "html_report": str(outcome.paths["html"].relative_to(root)), "evidence_ids": [f.id for f in findings]})
        return case_id

    ctx = context()
    draft = "Fictional example.org publication: Project Aurora opens in 2024. This invented draft is repeated by an example mirror and is not independent corroboration."
    findings = [fixture(ctx.entity, "publication_search_lead", "url", "https://example.org/draft", "https://example.org/draft", draft),
                fixture(ctx.entity, "publication_search_lead", "url", "https://example.net/mirror", "https://example.net/mirror", draft),
                fixture(ctx.entity, "publication_search_lead", "url", "https://example.org/correction", "https://example.org/correction",
                        "Fictional correction: Project Aurora has moved to 2025; the earlier 2024 announcement is superseded.", "2025-01-01T00:00:00+00:00")]
    case = save("Publication, copy and correction", ctx, findings,
                "3 observations; the first two share content. Open Reports: one mixed answer with original and counterevidence citations. Open Research desk for the contradiction.")
    record_entry(state, case, {"kind": "contradiction", "text": "The fictional draft says 2024; the later correction says 2025.", "evidence_ids": [findings[0].id, findings[2].id]})
    save_answer(state, case, {"question": "When did the fictional project open?", "assessment": "The collected fictional records conflict. The correction states 2025, while the earlier draft states 2024; independent verification remains open.",
                             "status": "mixed", "supporting": [findings[0].id], "counterevidence": [findings[2].id]})

    infrastructure = [fixture(Entity(kind="domain", value=domain), "resolves_to", "ip", "192.0.2.10", "https://example.org/synthetic-dns",
                              "Invented DNS observation for testing shared infrastructure.") for domain in ("example.org", "example.net")]
    save("Shared infrastructure is not ownership", ctx, infrastructure,
         "2 domain nodes connect to 1 documentation-only IP. They remain separate entities; no ownership relationship is inferred.")

    phone = context("+12025550123", "phone")
    case = store.create("TEST · Phone coverage limits")
    outcome = await investigate(phone, ["phone_local"], state, reports, case_id=case, available={"phone_local": PhoneLocalModule()})
    scenarios.append({"case_id": case, "title": "Phone coverage limits", "expected": "A fictional reserved phone example. Only numbering-plan metadata is available; no subscriber, accounts or location lookup. HTTP requests: 0.",
                      "html_report": str(outcome.paths["html"].relative_to(root)), "evidence_ids": [f.id for r in outcome.report.results for f in r.findings]})

    inputs = root / "inputs"
    inputs.mkdir()
    document = inputs / "fictional-publication.txt"
    document.write_text("FICTIONAL TEST DOCUMENT\nexample.org publishes a test notice. Contact: hello@example.org.\nThis nearby mention is not proof of who owns an email account.\n", encoding="utf-8")
    case = store.create("TEST · Local document evidence")
    outcome = await import_document(ctx, document, state, reports, case_id=case)
    scenarios.append({"case_id": case, "title": "Local document evidence", "expected": "Local document mentions of example.org and hello@example.org with an excerpt, document location and SHA-256 provenance. Nearby mentions remain tentative.",
                      "html_report": str(outcome.paths["html"].relative_to(root)), "evidence_ids": [f.id for r in outcome.report.results for f in r.findings]})
    manifest = {"schema_version": "personal-test-v1", "created_at": datetime.now(timezone.utc).isoformat(),
                "state": str(state), "reports": str(reports), "network_requests": 0,
                "scenarios": scenarios, "audit_valid": AuditLog(state).verify()[0],
                "user_acceptance": "pending; generated fixtures are not a passed usability or accuracy trial"}
    (root / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    checklist = {"version": 1, "result": "pending", "checks": [{"scenario": s["title"], "result": "pending", "notes": ""} for s in scenarios]}
    (root / "my-results.json").write_text(json.dumps(checklist, indent=2), encoding="utf-8")
    rows = "".join(f"<tr><td><a href='{html.escape(Path(s['html_report']).as_posix(), quote=True)}'>{html.escape(s['title'])}</a></td><td>{html.escape(s['expected'])}</td></tr>" for s in scenarios)
    (root / "index.html").write_text("<!doctype html><html lang='en'><meta charset='utf-8'><title>OSINT personal test</title>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'><style>body{font:17px/1.6 system-ui;max-width:1050px;margin:40px auto;padding:20px;background:#101d29;color:#e1edf6}a{color:#7fddc8}td,th{padding:18px;text-align:left;border-bottom:1px solid #425363}h1{line-height:1.2}</style>"
        "<h1>Your OSINT test workspace</h1><p>All four cases are fictional and were created offline. This workspace is separate from your existing cases.</p>"
        "<ol><li>In the desktop, choose a TEST case from the case selector.</li><li>Open Evidence; select a relationship to inspect its source.</li>"
        "<li>For the publication case, open Reports and Research desk.</li><li>Record pass, fail or unclear and your notes in my-results.json.</li></ol>"
        "<table><thead><tr><th>Case / open report</th><th>Expected result</th></tr></thead><tbody>" + rows + "</tbody></table>"
        "<h2>Next: optional live public-source trial</h2><p>Start guided research for <b>Wikimedia Foundation</b>, input type <b>name</b>, topic <b>Organization and publications</b>, "
        "profile <b>No-account sources</b>. Set a meaningful purpose, review the source plan and check authorization before running. "
        "Live requests go to the listed public providers; availability varies. Empty results and failed providers must remain visible.</p>"
        "<p>For strictly local storage, choose a workspace outside OneDrive or other synced directories. Local AI settings do not control operating-system file sync.</p></html>", encoding="utf-8")
    return manifest


def build_personal_test(directory):
    return asyncio.run(create_personal_test(directory))
