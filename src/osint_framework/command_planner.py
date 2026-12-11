"""Transparent local language rules; proposed plans never execute collection."""

import re

from .planning import ResearchIntent, plan_research
from .workflow import make_context


def interpret_command(text, *, state=None, secrets=None):
    text = text.strip()
    if not 8 <= len(text) <= 800 or any(ord(c) < 32 for c in text):
        raise ValueError("Enter a printable research request of 8–800 characters")
    if re.match(r"plan\s", text, re.I):
        subject, _, question = text[5:].partition("|")
        subject, question = subject.strip(), question.strip() or ResearchIntent().question
    else:
        # Explicit targets only. No model guesses an organization from an ambiguous sentence.
        targets = re.findall(r'https://[^\s<>"|]+|(?<![\w@])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}(?:/[^\s<>"|]*)?', text)
        targets = list(dict.fromkeys(t.rstrip(".,;)") for t in targets))
        quoted = re.findall(r'"([^"\n]{2,200})"|“([^”\n]{2,200})”', text)
        if len(targets) == 1:
            subject = targets[0]
        elif not targets and len(quoted) == 1:
            subject = next(s for s in quoted[0] if s)
        else:
            raise ValueError('Use one domain/HTTPS URL or one quoted organization: Research "Wikimedia Foundation" publications')
        question = text
    if len(question) > 500:
        raise ValueError("Keep the research question within 500 characters")
    lowered = question.casefold()
    rules = [
        ("documents", r"\b(local documents?|supplied documents?|compare documents?|pdf|ocr)\b"),
        ("media", r"\b(video|keyframes?|image metadata|media verification)\b"),
        ("infrastructure", r"\b(dns|certificates?|infrastructure|subdomains?|registration)\b"),
        ("organization", r"\b(organization|organisation|company|corporate|contracts?|procurement|publications?|partnerships?)\b"),
        ("events", r"\b(event|narrative|chronology|timeline)\b"),
        ("website", r"\b(website|web presence|archived pages|historical changes)\b"),
        ("exposure", r"\b(consented|my exposure|exposure audit)\b"),
    ]
    playbooks = [name for name, pattern in rules if re.search(pattern, lowered)] or ["overview"]
    limits = {}
    for word, key, maximum in (("pages", "max_pages", 20), ("requests", "max_requests", 200)):
        match = re.search(r"\b(\d+)\s+" + word + r"\b", lowered)
        if match:
            if not 1 <= int(match[1]) <= maximum:
                raise ValueError(f"Choose 1–{maximum} {word}")
            limits[key] = int(match[1])
    context = make_context(subject, "auto", "Local research plan preview", True, **limits)
    compatible = {"infrastructure": {"domain", "ip"}, "website": {"domain", "url"}, "organization": {"name", "domain", "url"}}
    notes = ["Local rule-based interpretation; review subject, question, source selection and limits before running.",
             "Host permission, authorization and collection are not granted by this preview."]
    accepted = []
    for playbook in playbooks:
        if playbook in compatible and context.input_type not in compatible[playbook]:
            notes.append(f"Requested {playbook} playbook is incompatible with this identifier; omitted.")
        else:
            accepted.append(playbook)
    accepted = accepted or ["overview"]
    intent = ResearchIntent(question=question, playbook=accepted[0], additional_playbooks=accepted[1:])
    plan = plan_research(context, intent, state=state, secrets=secrets)
    return {"context": context.model_dump(mode="json"), "intent": intent.model_dump(), "plan": plan,
            "interpretation_notes": notes, "network_requests": 0, "collection_started": False}
