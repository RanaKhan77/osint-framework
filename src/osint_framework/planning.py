"""Deterministic research playbooks. Planning never contacts a provider or infers identity."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .research import source_plan
from .search_queries import search_queries

Playbook = Literal["overview", "organization", "infrastructure", "website", "documents", "exposure", "media", "events"]

PLAYBOOKS = {
    "media": ("Local media verification", [
        ("documents", "What do the supplied media bytes and metadata establish?", "Inspect local image metadata and duplicates; sample video frames with optional FFmpeg."),
        ("verification", "Can the original publication and geographic context be corroborated?", "Record analyst-reviewed citations and context; do not infer identity or location from metadata alone."),
    ]),
    "events": ("Events and narratives", [
        ("origins", "Which original publications first recorded the event?", "Trace references; earliest collected evidence is not necessarily the first publication."),
        ("history", "Which dated observations establish the chronology?", "Record explicit temporal claims and separate event dates from collection times."),
        ("verification", "Which claims conflict or repeat the same original source?", "Record contradictions and copied-source dependencies before assessing corroboration."),
    ]),
    "overview": ("Public-source overview", [
        ("origins", "Which original sources describe the supplied subject?", "Prefer primary publications; retain the source and date."),
        ("history", "What changed over time?", "Compare dated observations; a missing result does not prove removal."),
        ("verification", "Which claims have independent support or competing explanations?", "Inspect supporting excerpts and copied-source overlap before accepting a claim."),
    ]),
    "organization": ("Organization and publications", [
        ("origins", "Which official publications establish the organization's public presence?", "Record explicit statements and distinguish similarly named organizations."),
        ("infrastructure", "Which internet assets have an explicit connection to the organization?", "Shared hosting and search matches alone do not establish ownership."),
        ("history", "How do publications and archived pages differ over time?", "Compare the same claim at dated sources; record revisions and gaps."),
        ("verification", "What evidence contradicts or qualifies the initial interpretation?", "Actively look for alternative explanations; keep unresolved claims open."),
    ]),
    "infrastructure": ("Internet infrastructure", [
        ("infrastructure", "What do DNS, registration and certificate sources report?", "Separate current observations from historical records."),
        ("history", "Which URLs and hostnames occur in public archives?", "An archived URL is a historical lead, not proof it is live."),
        ("verification", "Are apparent connections supported beyond shared infrastructure?", "Do not infer common ownership from IP addresses or certificates alone."),
    ]),
    "website": ("Website and archive research", [
        ("origins", "What does the permitted website explicitly publish?", "Collect original pages within exact approved host scope."),
        ("documents", "Which documents and references support its published claims?", "Review downloaded or imported documents; citations are leads until inspected."),
        ("history", "What changed in the archived versions?", "Record capture times separately from publication dates."),
    ]),
    "documents": ("Local document verification", [
        ("documents", "Where in the supplied documents is the claim stated?", "Use local document import and retain page or paragraph locations."),
        ("history", "Are there duplicate files or different document versions?", "Byte hashes and metadata do not establish authenticity."),
        ("verification", "Which original references support or contradict the document?", "Check references separately; metadata may be absent or manipulated."),
    ]),
    "exposure": ("Consented exposure audit", [
        ("origins", "Where do the explicitly supplied identifiers appear publicly?", "Restrict the audit to consented identifiers and submitted public pages."),
        ("verification", "Which published statements explicitly connect the supplied identifiers?", "Matching names and handles are candidates, not proof of identity."),
        ("history", "Which observations are current, historical, or no longer verifiable?", "Phone numbers and handles can be reassigned; retain uncertainty."),
    ]),
}

SOURCE_GROUPS = {
    "origins": {"github", "bluesky", "hackernews", "wikidata", "wikipedia", "brave", "github_repositories", "phone_search", "phone_pages", "webpage", "scrapy_pages", "scrapling_pages", "trafilatura_pages", "playwright_pages"},
    "infrastructure": {"dns", "rdap", "crtsh", "certspotter", "ripe", "internetdb", "urlscan", "shodan", "virustotal", "email_dns", "otx"},
    "history": {"wayback", "archive_urls", "commoncrawl"},
    "documents": {"sitemap"},
    "verification": set(),
}
SOURCE_GROUPS["origins"].update({"gleif", "crossref", "usaspending"})
SOURCE_GROUPS["documents"].add("crossref")


class ResearchIntent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(default="What does the available evidence establish, and what remains unknown?", min_length=8, max_length=500)
    playbook: Playbook = "overview"
    additional_playbooks: list[Playbook] = Field(default_factory=list, max_length=7)
    profile: Literal["quick", "broad"] = "quick"

    @field_validator("question")
    @classmethod
    def meaningful(cls, value):
        value = value.strip()
        if len(value) < 8 or any(ord(c) < 32 for c in value):
            raise ValueError("Research question needs 8–500 printable characters")
        return value


def plan_research(context, intent=None, *, state=None, secrets=None, sources=None):
    """Generate questions and accurate local coverage, without external calls."""
    intent = ResearchIntent.model_validate(intent or {})
    compatible = {"organization": {"domain", "url", "name"}, "infrastructure": {"domain", "ip"}, "website": {"domain", "url"}}
    playbooks = list(dict.fromkeys([intent.playbook, *intent.additional_playbooks]))
    for playbook in playbooks:
        if playbook in compatible and context.input_type not in compatible[playbook]:
            raise ValueError("This playbook needs " + ", ".join(sorted(compatible[playbook])) + " input; choose Public-source overview for other identifiers")
    rows = source_plan(context, profile=intent.profile, state=state, secrets=secrets) if sources is None else sources
    rows = [dict(row) for row in rows]
    if set(playbooks) <= {"documents", "media"}:
        for row in rows:
            row.update(selected=False, reason="Local document/media playbook: use local file tools; no online sources selected")
    selected = {row["source"] for row in rows if row["selected"]}
    online = selected - {"phone_local"}
    questions = []
    for playbook in playbooks:
        for key, question, method in PLAYBOOKS[playbook][1]:
            names = sorted(selected & SOURCE_GROUPS[key]) if playbook not in {"documents", "media"} else []
            questions.append({"id": key if len(playbooks) == 1 else playbook + ":" + key,
                              "playbook": playbook, "question": question, "method": method, "sources": names,
                              "status": "collection_available" if names else "analyst_review_or_import"})
    gaps = []
    if not online:
        gaps.append("No online discovery will run. Local checks do not search the internet.")
    if context.input_type == "phone":
        gaps.append("Numbering-plan data cannot identify a subscriber, linked accounts, or a current location.")
    if context.input_type == "email":
        gaps.append("Email-domain DNS configuration does not prove mailbox existence or ownership.")
    gaps.extend(row["source"] + ": " + row["reason"] for row in rows if not row["selected"])
    return {"schema_version": "research-plan-v1", "intent": intent.model_dump(),
            "subject": context.entity.model_dump(), "questions": questions, "sources": rows,
            "selected": sorted(selected), "online_sources": sorted(online), "gaps": gaps,
            "search_queries": [q for name in sorted(selected) for q in search_queries(context, name)],
            "phases": [
                {"id": "collect", "depends_on": [], "action": "Collect the selected sources once under the shared request budget; import local files separately."},
                {"id": "verify", "depends_on": ["collect"], "action": "Review original citations, dates, duplicate sources and similarly named subjects."},
                {"id": "challenge", "depends_on": ["verify"], "action": "Record contradictions and competing explanations; preview any follow-up scope."},
                {"id": "assess", "depends_on": ["challenge"], "action": "Save cited answers and unresolved gaps. Stop when the budget or evidence is exhausted."},
            ],
            "limits": {"requests": context.max_requests, "pages": context.max_pages,
                       "findings_per_source": context.max_findings, "allowed_hosts": context.allowed_hosts,
                       "search_languages": context.search_languages, "search_terms": context.search_terms},
            "stop_conditions": ["Operator cancellation", "Request/page limits", "Source cooldown or denied access",
                                "No ready sources; use local evidence or configure permitted access"],
            "method": "Deterministic playbook; questions are not automatically answered. No network or AI calls during planning."}


def format_research_plan(plan):
    lines = [PLAYBOOKS[plan["intent"]["playbook"]][0], plan["intent"]["question"], "",
             f"Subject: {plan['subject']['kind']} · {plan['subject']['value']}",
             f"Ready: {len(plan['online_sources'])} online sources · {len(plan['selected']) - len(plan['online_sources'])} local checks",
             f"Limits: {plan['limits']['requests']} requests · {plan['limits']['pages']} pages per page collector", ""]
    lines += ["Wikipedia search languages: " + ", ".join(plan["limits"].get("search_languages", ["en"])), ""]
    extra = plan["intent"].get("additional_playbooks", [])
    if extra:
        lines += ["Additional topics: " + ", ".join(PLAYBOOKS[p][0] for p in extra), ""]
    if plan.get("search_queries"):
        lines += ["Queries sent when collection runs (no automatic translation):"]
        lines += [f"  {q['source']} / {q['language'] or 'metadata index'}: {q['query']}" for q in plan["search_queries"]]
        lines += ["All queries share the run's request budget. Results are search leads.", ""]
    for index, question in enumerate(plan["questions"], 1):
        lines += [f"{index}. {question['question']}", "   " + question["method"],
                  "   Sources: " + (", ".join(question["sources"]) or "Analyst review / local import required")]
    lines += ["", "Research sequence", *[f"{p['id']}: {p['action']}" for p in plan.get("phases", [])]]
    lines += ["", "Coverage gaps", *["• " + gap for gap in plan["gaps"]], "", plan["method"]]
    return "\n".join(lines)


def outcome_summary(report):
    results = report.results
    total = sum(len(r.findings) for r in results)
    completed = sum(r.status in {"ok", "empty"} for r in results)
    failed = sum(r.status in {"error", "rate_limited", "skipped", "cancelled"} for r in results)
    names = {r.module.split(" / ", 1)[0] for r in results}
    local = bool(names) and names <= {"phone_local"}
    synthetic = bool(names) and names <= {"synthetic_fixture"}
    text = f"{total} observations · {completed}/{len(results)} sources completed · {failed} incomplete."
    if synthetic:
        text += " Synthetic demonstration; no provider requests."
    elif local:
        text += " Offline numbering checks only. No internet search was performed."
    elif not total:
        text += " No evidence returned within this scope; this does not establish absence."
    if any(r.truncated for r in results):
        text += " Some results reached their output limit."
    return text
