"""Reversible presentation groups. Original graph and evidence records stay intact."""

import copy
import hashlib


def group_graph(graph, annotations):
    graph = copy.deepcopy(graph)
    nodes = {n["id"]: n for n in graph.get("nodes", [])}
    parent = {i: i for i in nodes}

    def root(i):
        while parent[i] != i:
            i = parent[i]
        return i

    active = [a for a in annotations if a["kind"] == "merge" and a.get("active", True)]
    for entry in active:
        members = [i for i in entry["entity_ids"] if i in nodes and nodes[i]["kind"] in {"organization", "domain", "url", "record"}]
        for member in members[1:]:
            parent[root(member)] = root(members[0])
    components = {}
    for identifier in nodes:
        components.setdefault(root(identifier), []).append(identifier)
    mapped, output = {}, []
    for members in components.values():
        if len(members) == 1:
            output.append(nodes[members[0]])
            mapped[members[0]] = members[0]
            continue
        identifier = "group:" + hashlib.sha256("|".join(sorted(members)).encode()).hexdigest()[:24]
        relevant = [a for a in active if set(a["entity_ids"]) & set(members)]
        output.append({"id": identifier, "kind": "display_group", "value": f"Group ({len(members)}): " + nodes[members[0]]["value"],
                       "members": [nodes[i] for i in sorted(members)], "review_ids": [a["id"] for a in relevant],
                       "evidence_ids": sorted({i for a in relevant for i in a["evidence_ids"]}),
                       "meaning": "Analyst display group; not an identity assertion"})
        mapped.update({i: identifier for i in members})
    for edge in graph.get("edges", []):
        edge["original_source"], edge["original_target"] = edge["source"], edge["target"]
        edge["source"], edge["target"] = mapped[edge["source"]], mapped[edge["target"]]
    graph["nodes"] = output
    return graph
