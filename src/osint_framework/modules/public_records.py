"""No-account organizational records and publication leads, with bounded pagination."""

import re
from urllib.parse import quote

from ..core.schema import Entity, ModuleSpec
from ..search_queries import collect_search_queries
from .native import NativeModule, _array, _object, _selected, _text


class GleifModule(NativeModule):
    spec = ModuleSpec(name="gleif", input_types=["name"], rate_limit_per_min=6,
                      description="Legal-entity name candidates from the global LEI register; at most 40 records, no key",
                      terms_url="https://www.gleif.org/en/lei-data/gleif-api")

    async def run(self, context, http):
        findings = []
        for page in range(1, min(context.max_pages, 2) + 1):
            result = _object(await self.get(http, "https://api.gleif.org/api/v1/lei-records", params={
                "filter[entity.legalName]": context.query, "page[size]": 20, "page[number]": page}))
            rows = _array(result.get("data"))
            for item in rows[:20]:
                item = _object(item)
                attrs = _object(item.get("attributes"))
                lei = attrs.get("lei")
                if not isinstance(lei, str) or not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", lei):
                    raise ValueError("GLEIF returned an invalid LEI")
                entity = _object(attrs.get("entity"))
                name = _text(_object(entity.get("legalName")).get("name"), 300)
                url = "https://api.gleif.org/api/v1/lei-records/" + lei
                findings.append(self.finding(context, "legal_entity_candidate", "record", "LEI:" + lei, url,
                    confidence="tentative", metadata={"lei": lei, "legal_name": name,
                        "entity_status": _text(entity.get("status")), "jurisdiction": _text(entity.get("jurisdiction")),
                        "registration": _selected(_object(attrs.get("registration", {})), ("status", "lastUpdateDate", "nextRenewalDate")),
                        "excerpt": f"LEI {lei}: {name}", "page": page,
                        "possibly_truncated": bool(_object(result.get("links", {})).get("next")),
                        "note": "Name search candidate; analyst must resolve similarly named legal entities. No beneficial-owner inference."}))
                if len(findings) > context.max_findings:
                    return findings
            if not rows or not _object(result.get("links", {})).get("next"):
                break
        return findings


class CrossrefModule(NativeModule):
    spec = ModuleSpec(name="crossref", input_types=["name", "domain"], rate_limit_per_min=6,
                      description="Publication metadata and explicit DOI references from Crossref; search leads, no key",
                      terms_url="https://www.crossref.org/documentation/retrieve-metadata/rest-api/")

    async def run(self, context, http):
        return await collect_search_queries(context, "crossref", http, self._query)

    async def _query(self, context, http, query):
        findings = []
        for page in range(min(context.max_pages, 2)):
            response = _object(await self.get(http, "https://api.crossref.org/works", params={
                "query.bibliographic": query["query"], "rows": 10, "offset": page * 10}))
            if response.get("status") != "ok":
                raise ValueError("Crossref query did not succeed")
            message = _object(response.get("message"))
            rows = _array(message.get("items"))
            for item in rows[:10]:
                item = _object(item)
                doi = _text(item.get("DOI"), 500)
                if not re.fullmatch(r"10\.\d{4,9}/\S+", doi, re.I):
                    raise ValueError("Crossref returned an invalid DOI")
                url = "https://doi.org/" + quote(doi, safe="/")
                title = " ".join(_text(s, 300) for s in _array(item.get("title", [])))[:1000]
                references = []
                for ref in _array(item.get("reference", []))[:40]:
                    target = _text(_object(ref).get("DOI"), 500)
                    if re.fullmatch(r"10\.\d{4,9}/\S+", target, re.I):
                        references.append("https://doi.org/" + quote(target, safe="/"))
                findings.append(self.finding(context, "publication_search_lead", "url", url, url, confidence="tentative",
                    metadata={"title": title, "excerpt": title, "doi": doi, "publisher": _text(item.get("publisher")),
                              "matched_queries": [query],
                              "published": _object(item.get("published", {})).get("date-parts", [])[:1],
                              "reference_urls": list(dict.fromkeys(references)), "references_fetched": False,
                              "possibly_truncated": message.get("total-results", 0) > (page + 1) * 10,
                              "note": "Deposited bibliographic record; search relevance does not establish affiliation or scientific validity."}))
                for target in dict.fromkeys(references):
                    if len(findings) > context.max_findings:
                        break
                    findings.append(self.finding(context, "cites_publication", "url", target, url, confidence="certain",
                        subject=Entity(kind="url", value=url), metadata={"citation_origin": "Crossref deposited reference DOI",
                        "reference_fetched": False, "original_publication_verified": False, "matched_queries": [query]}))
                if len(findings) > context.max_findings:
                    return findings
            if len(rows) < 10:
                break
        return findings


AWARD_FIELDS = ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency", "Start Date", "End Date", "Description", "generated_internal_id"]


class USASpendingModule(NativeModule):
    spec = ModuleSpec(name="usaspending", input_types=["name"], rate_limit_per_min=6,
                      description="US federal contract recipient-name search; at most 40 award candidates, no account",
                      terms_url="https://api.usaspending.gov/docs/intro-tutorial")

    async def run(self, context, http):
        findings = []
        endpoint = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
        for page in range(1, min(context.max_pages, 2) + 1):
            result = _object(await http.lookup_json(endpoint, source=self.spec.name, rate_limit_per_min=6, payload={
                "filters": {"recipient_search_text": [context.query], "award_type_codes": ["A", "B", "C", "D"]},
                "fields": AWARD_FIELDS, "limit": 20, "page": page}))
            rows = _array(result.get("results"))
            for item in rows[:20]:
                item = _object(item)
                identifier = item.get("generated_internal_id")
                if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,300}", identifier):
                    raise ValueError("USAspending returned an invalid award identifier")
                url = "https://www.usaspending.gov/award/" + identifier
                metadata = _selected(item, tuple(AWARD_FIELDS))
                metadata.update({"excerpt": _text(item.get("Description")), "jurisdiction": "US federal",
                    "possibly_truncated": bool(_object(result.get("page_metadata", {})).get("hasNext")),
                    "note": "Recipient-name search lead. Verify legal entity and award dates; this is not all procurement worldwide."})
                findings.append(self.finding(context, "contract_award_candidate", "url", url, url, confidence="tentative", metadata=metadata))
                if len(findings) > context.max_findings:
                    return findings
            if not rows or not _object(result.get("page_metadata", {})).get("hasNext"):
                break
        return findings


def public_record_modules():
    return [GleifModule(), CrossrefModule(), USASpendingModule()]
