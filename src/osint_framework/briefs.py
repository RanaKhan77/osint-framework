"""Bounded case briefs. Recorded claims remain claims, never identity assertions."""

import html
import re
from collections import defaultdict
from urllib.parse import urlsplit

import networkx as nx

from .core.cases import CaseStore

# Only explicit profile/contact relationships can support cross-seed leads.
# Shared names, handles, employers, infrastructure and search hits are not bridges.
BRIDGE_RELATIONS = {"self_reports_email", "self_reports_phone", "self_reports_profile",
                    "publicly_lists_email", "publicly_lists_phone", "links_profile"}
BRIDGE_TYPES = {"profile", "email", "phone"}


def restricted(finding):
    metadata = finding.metadata
    return bool(metadata.get("stix_object_marking_refs") or metadata.get("stix_granular_markings")
                or "misp_attribute" in metadata)


def _category(entity):
    return {"profile": "public_profiles", "email": "contact_points", "phone": "contact_points",
            "username": "aliases", "name": "aliases", "organization": "organizations",
            "breach": "exposure_records", "domain": "infrastructure", "ip": "infrastructure",
            "url": "web_pages", "record": "records"}.get(entity.kind, "other")


def identity_brief(state, case_id, *, include_unreviewed=True, max_entities=1000):
    if type(max_entities) is not int or not 1 <= max_entities <= 2000:
        raise ValueError("max_entities must be 1–2000")
    store = CaseStore(state)
    case = store.get(case_id)
    seeds, outcomes, runs = {}, defaultdict(lambda: defaultdict(int)), 0
    # Stream reports; evidence aggregation below is separately bounded by CaseStore.
    for report in store.iter_reports(case_id):
        runs += 1
        seed = report.context.entity
        # Marked input values must not be revealed through a derived brief.
        if not report.stix_marking_definitions and not any(restricted(f) for r in report.results for f in r.findings):
            seeds[seed.id] = {"id": seed.id, "type": seed.kind, "value": seed.value}
        for result in report.results:
            outcomes[result.module][result.status] += 1
    selected_seeds = sorted(seeds.values(), key=lambda s: (s["type"], s["value"]))[:20]
    rows = store.evidence(case_id)
    usable, excluded = [], defaultdict(int)
    for row in rows:
        decision = row["review"]["decision"]
        if restricted(row["finding"]):
            excluded["restricted"] += 1
        elif decision == "rejected":
            excluded["rejected"] += 1
        elif decision == "unreviewed" and not include_unreviewed:
            excluded["unreviewed"] += 1
        else:
            usable.append(row)
    entities, incident, evidence, graph = {}, defaultdict(set), {}, nx.Graph()
    for row in usable:
        f = row["finding"]
        evidence[f.id] = {"id": f.id, "source": f.source, "subject_id": f.subject.id,
            "object_id": f.object.id, "relation": f.relation, "evidence_url": f.evidence_url,
            "observed_at": f.observed_at.isoformat(), "timestamp_kind": f.metadata.get("timestamp_kind", "unspecified"),
            "first_seen": row["first_seen"].isoformat(), "last_seen": row["last_seen"].isoformat(),
            "confidence": f.confidence, "review": row["review"], "origins": row["origins"],
            "import_sha256": f.metadata.get("import_sha256"), "runs": row["runs"]}
        for entity in (f.subject, f.object):
            entities[entity.id] = entity
            incident[entity.id].add(f.id)  # Self-loops count once.
        if (f.relation in BRIDGE_RELATIONS and f.subject.kind in BRIDGE_TYPES and
                f.object.kind in BRIDGE_TYPES and f.subject != f.object):
            if not graph.has_edge(f.subject.id, f.object.id):
                graph.add_edge(f.subject.id, f.object.id, evidence_ids=[])
            graph[f.subject.id][f.object.id]["evidence_ids"].append(f.id)
    # At most twenty bounded traversals, not a graph search for every entity/seed pair.
    paths = {}
    profile_ids = {e.value: e.id for e in entities.values() if e.kind == "profile"}
    for seed in selected_seeds:
        start = profile_ids.get(seed["value"], seed["id"]) if seed["type"] == "url" else seed["id"]
        if start in graph:
            paths[seed["id"]] = nx.single_source_shortest_path(graph, start, cutoff=3)
    ordered = sorted(entities, key=lambda key: (
        -sum(evidence[i]["review"]["decision"] == "accepted" for i in incident[key]),
        _category(entities[key]), entities[key].value.casefold(), key))[:max_entities]
    sections, leads, cited = defaultdict(list), [], set()
    for key in ordered:
        entity, ids = entities[key], sorted(incident[key])
        # Bound repeated citations in dense graphs; each omission is explicit.
        displayed_ids = ids[:50]
        cited.update(displayed_ids)
        connections = []
        for seed in selected_seeds:
            path = paths.get(seed["id"], {}).get(key)
            if not path:
                continue
            steps = []
            for left, right in zip(path, path[1:]):
                all_ids = sorted(graph[left][right]["evidence_ids"])
                step_ids = all_ids[:10]
                cited.update(step_ids)
                steps.append({"from": left, "to": right, "evidence_ids": step_ids,
                              "citations_truncated": len(all_ids) > 10})
            connections.append({"seed_id": seed["id"], "hops": len(path) - 1,
                                "path": path, "steps": steps,
                                "seed_match": "exact_typed_entity" if seed["id"] == path[0] else "exact_profile_url"})
        accepted = sum(evidence[i]["review"]["decision"] == "accepted" for i in ids)
        sections[_category(entity)].append({"id": key, "type": entity.kind, "value": entity.value,
            "profile_host": urlsplit(entity.value).hostname if entity.kind == "profile" else None,
            "accepted_evidence": accepted, "evidence_count": len(ids), "evidence_ids": displayed_ids,
            "citations_truncated": len(ids) > 50, "seed_connections": connections,
            "review_state": "accepted_evidence_present" if accepted else "unreviewed",
            "origins": sorted({origin for i in ids for origin in evidence[i]["origins"]})})
        if len(connections) >= 2:
            leads.append({"entity_id": key, "seed_ids": [c["seed_id"] for c in connections],
                          "interpretation": "Shared explicit contact/profile claims; verify ownership and dates manually."})
    cited_entities = set(ordered)
    for group in sections.values():
        for item in group:
            for connection in item["seed_connections"]:
                cited_entities.update(connection["path"])
    # Includes path intermediates and citation endpoints so every reference resolves.
    for identifier in cited:
        cited_entities.update((evidence[identifier]["subject_id"], evidence[identifier]["object_id"]))
    return {"schema_version": "identity-brief-v2", "case": case, "generated_from_saved_evidence": True,
        "seeds": selected_seeds, "sections": dict(sections), "convergent_leads": leads,
        "entities": {key: {"type": entities[key].kind, "value": entities[key].value}
                     for key in sorted(cited_entities) if key in entities},
        "evidence": {key: evidence[key] for key in sorted(cited)},
        "summary": {"runs": runs, "usable_evidence": len(usable),
            "accepted_evidence": sum(r["review"]["decision"] == "accepted" for r in usable),
            "unreviewed_evidence": sum(r["review"]["decision"] == "unreviewed" for r in usable),
            "rejected_evidence_excluded": excluded["rejected"], "restricted_evidence_excluded": excluded["restricted"],
            "entities_included": len(ordered), "entities_truncated": len(entities) > max_entities,
            "seeds_truncated": len(seeds) > 20, "path_hop_limit": 3},
        "source_outcomes": [{"source": source, "outcomes": dict(sorted(counts.items()))}
                            for source, counts in sorted(outcomes.items())],
        "method": "Saved query seeds, not confirmed identities. Only explicit contact/profile claims form paths. "
                  "Shared names, usernames, employers, search hits and infrastructure never form identity bridges. "
                  "Restricted records are excluded. Source counts are not probabilities; accepted evidence is not proof of ownership."}


def identity_brief_markdown(brief):
    def clean(value):
        value = html.escape(" ".join(str(value).split()), quote=True)
        return re.sub(r"([\\`*_{}\[\]()#+.!|>~-])", r"\\\1", value)

    lines = ["# Evidence brief: " + clean(brief["case"]["title"]), "", brief["method"], "",
             "## Summary", "", clean(brief["summary"]), "", "## Saved query seeds", ""]
    lines.extend(f"- {clean(s['type'])}: {clean(s['value'])}" for s in brief["seeds"])
    for category, items in brief["sections"].items():
        lines += ["", "## " + category.replace("_", " ").title(), ""]
        for item in items:
            lines += [f"- {clean(item['type'])}: {clean(item['value'])} — {clean(item['review_state'])}",
                      "  Evidence: " + ", ".join(item["evidence_ids"])]
            for connection in item["seed_connections"]:
                lines.append("  Claim path: " + " → ".join(clean(brief["entities"][i]["value"]) for i in connection["path"]))
                for step in connection["steps"]:
                    lines.append("  Step evidence: " + ", ".join(step["evidence_ids"]))
    lines += ["", "## Evidence citations", ""]
    for identifier, claim in brief["evidence"].items():
        lines.append(f"- {identifier}: {clean(claim['source'])}; {clean(claim['relation'])}; "
                     f"{clean(claim['evidence_url'])}; {clean(claim['observed_at'])}; "
                     f"{clean(claim['review']['decision'])}")
    lines += ["", "## Source outcomes", ""]
    lines.extend(f"- {clean(r['source'])}: {clean(r['outcomes'])}" for r in brief["source_outcomes"])
    return "\n".join(lines) + "\n"
