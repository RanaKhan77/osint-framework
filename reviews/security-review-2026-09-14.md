**OSINT Correlation Framework v0.5.0 — security and operational readiness review**

**Update, 15 September 2026:** Version 0.6 addresses the four reproduced findings below. The original reproductions now retain STIX markings, report 1.19× sample expansion, export the document WARC successfully and allow the authenticated request after anonymous quota exhaustion. See [the validation record](../docs/validation.md) and [release details](../docs/release-v06.md). The original review is retained below as history; its rating describes v0.5, not a fresh independent assessment of v0.6.

Reviewed 14 September 2026. Assessment: approximately **6/10 for supervised local research**, as a subjective engineering judgment, not a benchmark score. I would withhold approval for production team deployment and restricted intelligence sharing until the findings below are fixed and deployment acceptance tests pass. This is a useful working framework with significant controls, but it is not a complete or independently audited OSINT platform. The reviewer also assisted with its implementation; this is a self-review, not independent assurance.

The review covered collection boundaries, evidence identity and case aggregation, imports and exports, document processing, API authentication and authorization, queues, encryption, plugins, deployment configuration, tests and release integrity. Focused synthetic reproductions exercised actual application functions. No external targets were attacked, no real cases were changed, and no application fixes were made as part of this review. Findings are scoped to the code paths and conditions described below; this is not a claim that every possible vulnerability has been found.

**Confirmed findings, in remediation order**

1. **High / P1 — case aggregation can discard STIX sharing restrictions and relationship semantics.**

   Locations: `src/osint_framework/integrations/stix_exchange.py:60`, `src/osint_framework/core/schema.py:103`, `src/osint_framework/core/cases.py:131`.

   Two distinct STIX relationships between the same observables become the same generic `stix_relationship` finding identity. The upstream relationship ID and type are retained only in metadata. Case aggregation selects the latest finding's metadata, allowing a later unmarked claim to replace a restricted claim.

   Reproduction: import a valid synthetic STIX bundle with a TLP:RED `resolves-to` relationship followed by an unmarked `related-to` relationship between the same domain and IP. Both receive the identical finding ID `a742ca7325405e62a699980e`. Save the report, combine the case and export STIX. Three imported findings become two combined findings. Direct export has seven marked objects; combined export has zero marked objects. A marking definition without references does not apply restrictions to the exported evidence.

   Impact: loss of distinct claims and a risk of unintentionally sharing restricted intelligence. The test demonstrates lost restrictions, not an actual external disclosure. STIX applies object markings through references, and TLP:RED restricts further sharing. See the [STIX 2.1 standard](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) and [FIRST TLP guidance](https://www.first.org/tlp/).

   Required correction: preserve upstream claim identity and relationship semantics; conservatively retain applicable restrictions across aggregation and versions. Removing restrictions must require an explicit, justified declassification process. Acceptance tests must cover import → save → combine → export, both relationship orders, repeated runs and granular markings.

2. **Medium / P2 — anonymous requests can exhaust the API budget for authenticated users.**

   Location: `src/osint_framework/team.py:188`.

   The server-wide 600-request window is consumed before authentication, including by `/health`. An in-process ASGI reproduction issued 600 unauthenticated health requests in 4.36 seconds. The next authenticated `/cases` request returned HTTP 429, while the token remained valid.

   Impact: any client that can reach the API can consume the shared allowance and deny legitimate requests for the remainder of the rate window. Default loopback binding reduces exposure; deployments reachable by other clients increase it. This is an availability weakness, not an authentication bypass. No Internet load test was performed.

   Required correction: separate anonymous client limits from authenticated capacity, retain fair per-principal limits, and add ingress connection/body timeouts. Trust forwarded client addresses only from configured proxies. Test that anonymous floods do not consume all authenticated capacity. These controls address the resource-budget issues described by [OWASP API4](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/).

3. **Medium / P2 — STIX import limits do not bound expanded evidence size.**

   Location: `src/osint_framework/integrations/stix_exchange.py:49`.

   Every imported finding embeds the bundle's full marking-definition collection. A synthetic 119,412-byte input containing one large statement marking and 20 relationships produced 21 findings and a 2,346,021-byte report: **19.65× amplification**. This is below the 10 MB input limit. Finding-count limits do not prevent repeated large metadata from consuming substantial memory and storage.

   Impact: an operator-supplied import can expand substantially during report generation, persistence and export. An out-of-memory failure was not induced; larger exhaustion potential is an inference from the demonstrated duplication. Case APIs also load and serialize complete report histories without pagination, increasing the scaling concern.

   Required correction: store shared provenance/marking definitions once and reference them. Enforce aggregate metadata and output budgets before persistence, paginate case history, and impose process resource ceilings. Test bounded failure with large shared metadata and long case histories.

4. **Medium / P2 — imported document evidence fails WARC export and leaves a partial file.**

   Locations: `src/osint_framework/documents.py:124`, `src/osint_framework/evidence.py:148`.

   The document importer records hash, path, byte count, original name and encryption status. WARC export unconditionally requires `url` and `captured_at`. Importing a synthetic text document through the real workflow and exporting its report raises `KeyError: 'url'` after creating the output file.

   Impact: a supported evidence-preservation workflow fails, and an incomplete archive remains. This is a reliability and evidence-handling defect, not demonstrated code execution. The release documentation's statement that document URNs are retained in WARC is not supported by this workflow.

   Required correction: introduce a validated artifact schema with a capture timestamp and document locator such as `urn:sha256:<digest>`. Prevalidate artifacts and write exports atomically. Acceptance tests must use real document imports, including mixed web/document and encrypted cases, and confirm that failure leaves no misleading final archive.

**What is already useful**

The framework supports multiple identifier types, source adapters, case history, evidence graphs, analyst review and export. Several design choices help security: public-address DNS pinning and bounded requests for page collection; explicit source/host scope; HTML escaping and report CSP; hashed expiring team tokens and case permissions; optional authenticated encryption; and signed evidence bundles verified with a separately trusted public key. These are worthwhile controls, not proof that all connected workflows are correct.

Phone matches, usernames and email co-occurrence remain leads. They do not prove a person's identity, account ownership or current location. Source count also does not measure completeness or accuracy. Sherlock, Maigret, theHarvester and Amass integrations currently consume offline exports; they are not validated automatic runners. Python plugins remain trusted code, and a subprocess or executable hash is not an operating-system sandbox.

**Verification and remaining uncertainty**

- Fresh regression run: **309 passed, 1 skipped**, with two upstream TestClient deprecation warnings. PostgreSQL integration was skipped because no test server was configured.
- Ruff passed. Release checksums, ZIP integrity and exclusions passed; all **49 Python source files** matched the clean installed release.
- The four findings above were reproduced separately despite the passing regression suite. Existing tests need stronger cross-feature scenarios.
- Real PostgreSQL/container operation, an external identity provider, OpenCTI server ingestion and authenticated provider contracts still need deployment acceptance testing. Fixture tests do not establish that those deployments work.
- There is no measured source precision/recall, identity-correlation accuracy, broad live-provider reliability or production load benchmark. Backup/restore and retention need operational validation. Earlier descriptions of the project as complete should be read as implementation milestones, not security or coverage assurance.

Use the current version for supervised local work on appropriately scoped public data, with analyst verification of findings. Defer restricted STIX sharing until finding 1 is resolved. Fix findings 2–4 before relying on the optional team service or document archival workflow. Then validate a realistic deployment and obtain a separate review by someone who did not implement it. More integrations should follow those corrections, rather than serve as the readiness criterion.

**Reproduction evidence**

The isolated script is `.release-check/security-review-20260914/reproduce.py`. From the project directory, run `.venv\Scripts\python.exe .release-check/security-review-20260914/reproduce.py`. It creates a new synthetic run directory; it does not use the normal case workspace or contact external targets.

Recorded results: `.release-check/security-review-20260914/run-d6367f83e6/results.json`. These review artifacts are separate from the existing release packages.
