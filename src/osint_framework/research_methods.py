"""Bounded research aids: explicit language variants, document comparison and next steps."""

import difflib
import hashlib
import re
from pathlib import Path

from .assessment import review_case
from .documents import document_bytes, extract_document
from .review_ledger import current_entries

TERMS = {
    "en": ["annual report", "procurement", "partnership", "correction"],
    "hi": ["वार्षिक रिपोर्ट", "निविदा", "साझेदारी", "संशोधन"],
    "es": ["informe anual", "contratación", "colaboración", "corrección"],
    "fr": ["rapport annuel", "marché public", "partenariat", "rectification"],
}


def query_variants(subject, *, languages=None, terms=None):
    if not 1 <= len(subject.strip()) <= 200 or any(ord(c) < 32 for c in subject):
        raise ValueError("Provide a subject of 1–200 printable characters")
    languages = list(dict.fromkeys(languages or ["en"]))
    terms = list(dict.fromkeys(terms or []))
    if set(languages) - TERMS.keys() or len(terms) > 10 or any(not 1 <= len(t.strip()) <= 100 for t in terms):
        raise ValueError("Use en, hi, es or fr, and at most ten terminology variants of 1–100 characters")
    seed = subject.replace('"', ' ').strip()
    return {"queries": [{"language": lang, "query": f'"{seed}" "{term.replace(chr(34), " ")}"', "review_required": True}
                         for lang in languages for term in list(dict.fromkeys(TERMS[lang] + terms))],
            "method": "Fixed research vocabulary plus analyst terms; not machine translation or automatic query execution.",
            "scope": "Review relevance and scope before sending any query to a search provider."}


async def compare_documents(before, after, *, language="eng"):
    paths = [Path(before), Path(after)]
    hashes = [hashlib.sha256(document_bytes(p)).hexdigest() for p in paths]
    pages = [await extract_document(p, language) for p in paths]
    if hashes != [hashlib.sha256(document_bytes(p)).hexdigest() for p in paths]:
        raise ValueError("A document changed during comparison")
    text = ["\n".join(p["text"] for p in doc) for doc in pages]
    diff = list(difflib.unified_diff(text[0].splitlines()[:5000], text[1].splitlines()[:5000], fromfile=hashes[0], tofile=hashes[1], n=2))
    refs = [sorted(set(re.findall(r'https?://[^\s<>"\]\)]+', t)))[:100] for t in text]
    return {"before_sha256": hashes[0], "after_sha256": hashes[1], "identical_bytes": hashes[0] == hashes[1],
            "diff": diff[:1000], "truncated": len(diff) > 1000 or any(len(t.splitlines()) > 5000 for t in text),
            "references_before": refs[0], "references_after": refs[1],
            "note": "Extracted text comparison; formatting, authenticity and publication dates are not verified. References are unvisited leads."}


def next_questions(state, case_id):
    review = review_case(state, case_id)
    entries = current_entries(state, case_id)
    items = [{"priority": 100, "question": "Resolve the recorded contradiction: " + row["text"], "citations": row["evidence_ids"],
              "reason": "An analyst recorded competing observations"} for row in entries if row["kind"] == "contradiction"]
    from .citation_tracing import trace_citations
    for reference in trace_citations(state, case_id)["uncollected_references"][:20]:
        items.append({"priority": 80, "question": "Inspect the cited publication: " + reference["url"],
                      "citations": reference["citations"], "reason": "An explicit reference has not been captured; review access and original-source status"})
    for answer in review["assessments"]:
        if answer["citation_warnings"]:
            items.append({"priority": 100, "question": "Reassess: " + answer["question"], "citations": answer["citation_warnings"], "reason": "Cited evidence is rejected or missing"})
    for question in review["questions"]:
        if question["status"] in {"open", "mixed"}:
            items.append({"priority": 70 if question["status"] == "mixed" else 50, "question": question["question"], "citations": [], "reason": "Unresolved research question"})
    from .core.cases import CaseStore
    reports = CaseStore(state).reports(case_id)
    source_runs, seen, gains = {}, set(), []
    for report in reports:
        # Aggregate research output repeats child findings; skip these consolidation reports.
        if report.run_id.startswith("research-") or any(" / " in r.module for r in report.results):
            continue
        ids = {f.id for r in report.results for f in r.findings}
        signature = report.context.model_dump_json()
        complete = bool(report.results) and all(r.status in {"ok", "empty"} and not r.truncated for r in report.results)
        gains.append((signature, len(ids - seen) if complete else None))
        seen |= ids
        for result in report.results:
            source_runs.setdefault((result.module, signature), []).append((result.status if not result.truncated else "truncated", {f.id for f in result.findings}))
    repeated = sorted({source for (source, _), runs in source_runs.items() if len(runs) >= 2 and runs[-1][0] in {"ok", "empty"}
                and runs[-2][0] in {"ok", "empty"} and runs[-1][1] <= runs[-2][1]})
    stop = len(gains) >= 2 and gains[-1][0] == gains[-2][0] and gains[-1][1] == gains[-2][1] == 0
    return {"questions": sorted(items, key=lambda r: -r["priority"])[:50], "deprioritize_sources": repeated,
            "stop_suggested": stop,
            "reason": "Two consecutive complete runs under the same scope added no new evidence IDs" if stop else "Review access, remaining questions and request budget",
            "automatic_collection": False, "scope_expansion_requires_review": True}
