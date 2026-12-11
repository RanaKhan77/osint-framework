"""Trace explicit publication references already in a case; never fetch a new URL implicitly."""

from collections import defaultdict

from .core.cases import CaseStore
from .core.schema import normalize


def trace_citations(state, case_id, *, max_depth=3, max_paths=100):
    if type(max_depth) is not int or not 1 <= max_depth <= 5 or type(max_paths) is not int or not 1 <= max_paths <= 200:
        raise ValueError("Choose depth 1–5 and 1–200 citation paths")
    edges, captured, observations = {}, set(), {}
    target_citations = defaultdict(set)
    truncated = False
    for row in CaseStore(state).evidence(case_id):
        if row["review"]["decision"] == "rejected":
            continue
        finding = row["finding"]
        if finding.relation == "page_observed" and finding.subject.kind == "url":
            captured.add(finding.subject.value)
        origin = finding.subject.value if finding.relation in {"cites_publication", "cites_url"} and finding.subject.kind == "url" else finding.evidence_url
        references = finding.metadata.get("reference_urls", [])
        references = list(references[:100]) if isinstance(references, list) else []
        if finding.relation in {"cites_publication", "cites_url"} and finding.object.kind == "url":
            references.append(finding.object.value)
        for target in references:
            try:
                target, origin = normalize("url", target), normalize("url", origin)
            except (ValueError, TypeError, AttributeError):
                continue
            if target == origin:
                continue
            if (origin, target) not in edges and len(edges) >= 2000:
                truncated = True
                continue
            edges.setdefault((origin, target), set()).add(finding.id)
            target_citations[target].add(finding.id)
            observed = finding.observed_at.isoformat()
            observations[target] = min(observations.get(target, observed), observed)
    adjacency = defaultdict(list)
    for (origin, target), ids in sorted(edges.items()):
        adjacency[origin].append((target, sorted(ids)))
    paths = []
    def walk(nodes, citations):
        if len(paths) >= max_paths:
            return
        following = adjacency.get(nodes[-1], [])
        if not following or len(nodes) > max_depth:
            paths.append({"urls": nodes, "citations": sorted(set(citations)), "stop": "depth_limit" if following else "no_further_recorded_reference"})
            return
        for target, ids in following:
            if target in nodes:
                paths.append({"urls": nodes + [target], "citations": sorted(set(citations + ids)), "stop": "cycle"})
            else:
                walk(nodes + [target], citations + ids)
            if len(paths) >= max_paths:
                break
    for origin in sorted(adjacency):
        walk([origin], [])
        if len(paths) >= max_paths:
            break
    return {"edges": [{"source": source, "target": target, "citations": sorted(ids)} for (source, target), ids in sorted(edges.items())],
            "paths": paths, "path_limit_reached": len(paths) >= max_paths,
            "uncollected_references": [{"url": target, "citations": sorted(target_citations[target]),
                "earliest_observation": observations[target]} for target in sorted(observations) if target not in captured][:200],
            "edge_limit_reached": truncated,
            "network_requests": 0, "original_publication_verified": False,
            "method": "Explicit recorded citations only. Terminal nodes are research candidates, not verified originals. Collection timestamps are not publication dates."}
