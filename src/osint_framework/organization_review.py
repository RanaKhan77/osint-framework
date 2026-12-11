"""Bounded organization-name candidates for human review; never person resolution."""

import re
import unicodedata
from itertools import combinations

from .core.cases import CaseStore

SUFFIXES = {"inc", "incorporated", "ltd", "limited", "llc", "plc", "corp", "corporation", "gmbh"}


def name_tokens(name):
    tokens = re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", name).casefold())
    while tokens and tokens[-1] in SUFFIXES:
        tokens.pop()
    return frozenset(tokens)


def candidate_pairs(records, *, threshold=0.8):
    if not 0.5 <= threshold <= 1 or len(records) > 100:
        raise ValueError("Use at most 100 organizational records and similarity threshold 0.5–1")
    pairs = []
    for left, right in combinations(records, 2):
        a, b = name_tokens(left["name"]), name_tokens(right["name"])
        if left["id"] == right["id"] or min(len(a), len(b)) < 2:
            continue
        score = len(a & b) / len(a | b)
        if score < threshold:
            continue
        conflicts = [key for key in ("lei", "jurisdiction") if left.get(key) and right.get(key) and left[key] != right[key]]
        if left.get("conflicting_observations") or right.get("conflicting_observations"):
            conflicts.append("conflicting_observations_within_record")
        pairs.append({"entity_ids": [left["id"], right["id"]], "names": [left["name"], right["name"]],
            "evidence_ids": sorted(set(left["evidence_ids"] + right["evidence_ids"])),
            "name_token_similarity": round(score, 4), "conflicting_fields": conflicts,
            "recommendation": "keep_separate_pending_review" if conflicts else "review_original_records",
            "automatic_merge": False, "meaning": "Name similarity is a review lead, not a probability or proof of common identity."})
    return sorted(pairs, key=lambda p: (-p["name_token_similarity"], p["entity_ids"]))


def review_organizations(state, case_id):
    rows = CaseStore(state).evidence(case_id, limit=2001)
    records = {}
    for row in rows[:2000]:
        if row["review"]["decision"] == "rejected":
            continue
        finding = row["finding"]
        for entity in (finding.subject, finding.object):
            legal_record = entity.kind == "record" and re.fullmatch(r"LEI:[A-Z0-9]{18}[0-9]{2}", entity.value)
            if entity.kind != "organization" and not legal_record:
                continue
            name = entity.value if entity.kind == "organization" else finding.metadata.get("legal_name")
            if not isinstance(name, str) or not 1 <= len(name) <= 300:
                continue
            if entity.id not in records:
                if len(records) >= 100:
                    continue
                records[entity.id] = {"id": entity.id, "name": name, "evidence_ids": [],
                    "lei": entity.value[4:] if legal_record else "", "jurisdiction": "", "conflicting_observations": []}
            record = records[entity.id]
            if name_tokens(name) != name_tokens(record["name"]) and "name" not in record["conflicting_observations"]:
                record["conflicting_observations"].append("name")
            # Do not silently resolve conflicting metadata within a record.
            jurisdiction = finding.metadata.get("jurisdiction", "")
            if isinstance(jurisdiction, str) and len(jurisdiction) <= 100:
                if record["jurisdiction"] and jurisdiction and record["jurisdiction"] != jurisdiction and "jurisdiction" not in record["conflicting_observations"]:
                    record["conflicting_observations"].append("jurisdiction")
                record["jurisdiction"] = jurisdiction if not record["jurisdiction"] else record["jurisdiction"]
            if finding.id not in record["evidence_ids"] and len(record["evidence_ids"]) < 50:
                record["evidence_ids"].append(finding.id)
    candidates = candidate_pairs(list(records.values()))
    return {"records": list(records.values()), "candidates": candidates[:200],
            "bounds_reached": len(rows) > 2000 or len(records) >= 100 or len(candidates) > 200,
            "network_requests": 0, "automatic_merges": 0,
            "method": "Unicode-normalized organization-name token overlap; excluded person/name/phone/email/profile entities. Review citations and conflicting LEIs/jurisdictions before any manual display grouping."}
