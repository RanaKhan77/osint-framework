# Professional pilot: threat model and acceptance package

Scope: a bounded public-source research desktop, with an optional authenticated team service. Protect case content, credentials, source restrictions, original evidence, review attribution and collection budgets. Treat retrieved pages, imports, archives and model output as hostile data.

| Threat / failure | Existing control and new verification | Required deployment check |
| --- | --- | --- |
| Cross-case disclosure or privilege escalation | Case ACL checks on every new review/assistant/resume route; tests for anonymous, outsider and viewer access | Two real organizations/users, IdP issuer/audience/expiry/revocation/MFA and worker revocation during queued work |
| SSRF and credential leakage | Shared pinned public-page transport, API allowlist, no redirect credentials, fixed loopback model endpoint, bounded allowlisted model context | Proxy/firewall egress capture, malicious DNS/redirect corpus, secret scanning of logs and exports |
| Prompt injection and unsupported model output | No model tools; untrusted-source framing; local GGUF check before evidence transmission; case-local citations, literal quotation checks and explicitly unverified inferences | Expand the synthetic local-model challenge to independently labelled adversarial relevance tests; verify server cloud disablement and logging retention |
| Archive/document parser abuse | Byte/record/output/time limits, isolated document extractor, validated archives and dedicated ephemeral browser replay with external destinations blocked; repaired isolated packaging dependencies | Parser fuzzing, malicious file corpus, browser/decoder native dependency review and process/OS containment assessment |
| Crashed workers or duplicated requests | Explicit resume, job lease checks, persisted pre-send budget reservations, completed-source/page checkpoints | Abrupt process/power failure at each checkpoint boundary, restored artifact availability, multiple hosts and PostgreSQL locking |
| False associations / copied corroboration | No automatic person merge; cited annotations; reliability distinct from confidence; copied-content hints | Representative consented/synthetic labelled cases, independent annotators and error analysis |
| Unauthorized export and incomplete redaction | Explicit exports; structural redaction omits narrative/identifiers; signed bundles and preserved handling markings | Disclosure review, recipient policy, metadata inspection, source-count inference risk |
| Evidence loss / stale restoration | Hash-verified SQLite and referenced-artifact backup/restore, ciphertext preservation and immutable report hashes; pending jobs cancelled; holds enforced | Operational recovery drills, credentials/original imports/unfinished crawl cache handling and external database backup |
| Resource exhaustion and overload | Case/output/job budgets, bounded concurrency, rate limits; short synthetic ASGI workload | Sustained real HTTP/TLS workloads and long-running recovery tests on intended hardware |

## Accuracy evaluation protocol

Create a permissioned benchmark split with organizations, infrastructure, documents and exposure audits. Include shared infrastructure, reused handles/numbers, copied articles, contradictory dates, malformed imports, removed pages, multilingual variants and missing access. Keep a held-out set separate from development fixtures. Record annotation provenance and disagreements.

Measure extraction precision/recall, incorrect relationship acceptance, missed evidence, broken citations, duplicate-source overcount, stale-date errors and unresolved-case rate separately. Report results by source/input/language/access and publish confidence intervals only where the sample design supports them. The existing fixture benchmark is regression evidence, not a real-world accuracy claim. Do not invent numeric acceptance thresholds: the deploying organization must set them before the pilot.

## Required sign-off record

Record organization, environment/hardware, pinned release/dependencies, data permissions, threat-model owner, independent reviewer, benchmark version, expected workload, RTO/RPO, retention policy and acceptance thresholds. Attach PostgreSQL/IdP/load/recovery/security findings and remediation evidence. Obtain independent review and organizational acceptance before describing a deployment as production-ready. None of those approvals is implied by this file.
