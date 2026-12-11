"""Searchable collection capabilities; unknown geographic/language coverage stays unknown."""

from .catalog import inventory
from .core.health import SourceHealth
from .planning import SOURCE_GROUPS

# Documented provider scope, not measured recall or a claim of exhaustive coverage.
PROFILES = {
    "gleif": {"geography": "Global LEI-register participants; entities without LEIs are absent", "languages": ["multilingual legal names"],
              "freshness": "Registration lastUpdateDate and nextRenewalDate retained; current query is not a historical register snapshot"},
    "crossref": {"geography": "Global publications deposited by participating members", "languages": ["multilingual metadata"],
                 "freshness": "Deposited publication dates retained; deposits and reference lists can be incomplete"},
    "usaspending": {"geography": "US federal contracts (A–D award types); excludes non-US and state/local procurement", "languages": ["en"],
                    "freshness": "Award dates retained; reporting delays/corrections depend on the submitting agency"},
    "wikipedia": {"geography": "Global topics in selected encyclopedia editions; uneven editorial coverage", "languages": ["en", "hi", "es", "fr"],
                  "freshness": "Search-result revision timestamp retained; publication origins require separate verification"},
    "dns": {"geography": "Global public DNS", "languages": ["protocol identifiers"], "freshness": "Current resolver response; cached according to DNS TTL"},
    "rdap": {"geography": "Participating domain registries and IP registries", "languages": ["protocol identifiers"], "freshness": "Current registry response; registration events are not a full ownership history"},
    "archive_urls": {"geography": "Global URLs captured by the Internet Archive; coverage varies", "languages": ["language-independent URL index"], "freshness": "CDX capture timestamps retained; not live page existence"},
}


def source_catalogue(state=None, *, text="", category="", input_type="", access="", language="", geography="", secrets=None):
    health = SourceHealth(state).snapshot() if state else {}
    rows = inventory(credentials=secrets, health=health)
    groups = {name: sorted(group for group, sources in SOURCE_GROUPS.items() if name in sources) for name in {r["name"] for r in rows}}
    for row in rows:
        row["questions"] = groups[row["name"]] or ["local evidence" if row["mode"] == "offline import" else "setup"]
        row["geography"] = "provider-dependent; completeness unknown"
        row["languages"] = ["en"] if row["name"] == "wikipedia" else ["unspecified"]
        row["cost"] = "no API key required; quotas and terms apply" if row.get("access") == "no_key" else "check provider or local tool terms"
        row["cannot_establish"] = "Complete coverage, source truth, identity ownership, or independent corroboration"
        row["freshness"] = "Observation time does not establish publication time; recheck relevant source records"
        row.update(PROFILES.get(row["name"], {}))
        row["coverage_basis"] = "Documented provider scope; recall has not been measured" if row["name"] in PROFILES else "Coverage not yet characterized"
        row["last_success_at"] = health.get(row["name"], {}).get("last_success_at")
        row["alternatives"] = [other["name"] for other in rows if other["name"] != row["name"]
                               and set(other["inputs"]) & set(row["inputs"])
                               and set(groups[other["name"]]) & set(groups[row["name"]])][:8]
    return [r for r in rows if (not text or text.casefold() in str(r).casefold())
            and (not category or category in r["questions"]) and (not input_type or input_type in r["inputs"])
            and (not access or r.get("access") == access) and (not language or language in r["languages"])
            and (not geography or geography.casefold() in r["geography"].casefold())]
