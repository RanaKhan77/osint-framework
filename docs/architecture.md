# Architecture

Runtime overview for OSINT Correlation Framework v0.14.x. The project is a local,
evidence-first toolkit. It is not a hosted service, a whole-internet search engine,
or an identity-verification system.

![Runtime architecture](images/architecture.svg)

> Scope note: this page explains how the code fits together. It does not claim that
> every public source is covered, that collected identifiers belong to one person,
> or that a report is suitable for legal, employment, or safety decisions without
> independent review.

## Design goals

- **Evidence before inference.** Every observation carries a source, timestamp,
  confidence, legal basis, and provenance metadata.
- **Exact correlation only.** Typed identifiers are linked exactly. There is no
  implicit person merging, face matching, or bulk-person enumeration.
- **Fail closed.** Policy acceptance and audit-chain verification precede a run.
- **Bounded collection.** Per-source deadlines, request budgets, pacing, host
  scoping, and robots checks for page collection.
- **Reproducible outputs.** Immutable report versions, JSON, GraphML, and local
  case history.

## Runtime layers

| Layer | Main modules | Responsibility |
|---|---|---|
| Interfaces | `cli.py`, `desktop.py`, `workbench.py`, `team.py` | CLI commands, PySide6 desktop/workbench, optional loopback team API |
| Guardrails | `core/audit.py`, `core/ratelimit.py`, `core/credentials.py`, `core/http.py` | Consent and hash-chained audit, persistent pacing, credentials, bounded HTTPS |
| Orchestration | `core/engine.py`, `registry.py`, `catalog.py` | Module selection, concurrency and deadlines, source health, plugin loading |
| Collection | `modules/`, `integrations/` | Native and free adapters, scoped web collection, import and exchange contracts |
| Evidence model | `core/schema.py`, `core/correlator.py` | Canonical findings, exact identifier graph, evidence deduplication |
| Outputs and state | `report.py`, `core/cases.py`, `core/vault.py`, `jobs.py`, `backup.py` | HTML/JSON/GraphML reports, cases, audit state, vault, jobs, backups |

## End-to-end flow

1. **Authorize.** `osint init` records policy acceptance. Each research run requires
   a purpose and `--authorized`. The engine also verifies the audit chain before
   collection starts (`core/engine.py`).
2. **Select sources.** `registry.py` combines built-in, free, discovery,
   public-record, extraction, webpage, phone, Scrapy, and sitemap modules. Plugins
   are loaded only when explicitly named.
3. **Collect within bounds.** The engine runs modules with a four-way semaphore, a
   240-second per-source timeout, a request budget, persistent pacing, and isolated
   failures. `core/http.py` handles bounded HTTPS, DNS pinning, snapshots, and cache
   hits. Missing keys, unsupported inputs, paused providers, rate limits, and
   errors become explicit module statuses.
4. **Normalize.** Adapters return canonical `Finding` objects (`core/schema.py`)
   with subject and object entities, relation, confidence, source, evidence URL,
   observed time, legal basis, and metadata.
5. **Correlate.** `core/correlator.py` builds an exact typed-identifier graph and
   deduplicates evidence. It does not perform fuzzy person merging or face matching.
6. **Report.** `report.py` writes self-contained offline HTML with a content
   security policy and escaped untrusted data, plus JSON and GraphML. Cases
   (`core/cases.py`) store immutable report versions, notes, reviews, and hash
   checks.
7. **Audit.** `core/audit.py` appends hash-chained events for run start, finish,
   abort, and module outcomes. `osint audit-verify` checks the chain and report
   digests.

## Trust boundaries

| Boundary | What crosses it | Control |
|---|---|---|
| Local process | Operator commands, local files, state | Runs with the operator's privileges; audit and state stay local |
| Network | Provider APIs and explicitly scoped public pages | Opt-in, paced, bounded HTTPS, host scope, robots checks, no hidden browser |
| Credentials | Provider keys, optional keychain entries | Environment variables or explicit keychain access; masked in the UI |
| Plugins | Installed Python entry points | Opt-in only, explicit approval, cannot replace a built-in module |
| Reports | Evidence and personal data | Self-contained HTML, CSP, escaping, immutable versions; handle as sensitive data |
| Team API | Roles, tokens, case access | Loopback only; remote TLS, SSO, and MFA remain deployment work |
| Data retention | Reports, cases, audit, backups | Operator-managed local files; deployment-specific retention is not automated |

## Failure semantics

| Status | Meaning | Operator action |
|---|---|---|
| `ok` | Findings were returned | Review evidence and provenance |
| `empty` | No matching observation was returned | Do not treat as absence; check scope and source coverage |
| `skipped` | Unsupported input, missing key, or paused provider | Fix setup or select another source |
| `rate_limited` | Local pacing or provider cooldown | Wait and inspect the rate-limit state |
| `error` | Collection failed | Read the message, check provider status, retry if appropriate |
| `partial` | Some findings, but the source did not complete | Treat as incomplete; review the truncation flag |

Repeated provider failures can pause a source for 15 minutes. `osint doctor` shows
the last saved outcomes without making provider requests. A failed source never
becomes a claim that the evidence does not exist.

## Storage layout

- `.osint-state/` (default): audit database, pacing state, source health, and cases.
- `reports/`: per-run HTML, JSON, GraphML, and any preserved evidence files.
- `demo-report/synthetic-demo/`: the fully offline synthetic demo output.
- The case database: saved cases, notes, reviews, immutable report versions, and
  hash checks under the state directory.
- Optional vault and backups: encrypted new workspaces and artifact-inclusive
  backups. Encrypted captures stay encrypted.
- `--state PATH`: share audit and pacing state across invocations that should use
  the same limits.

Reports can contain personal data even when the source was public. Treat report
directories, cases, and backups as sensitive local data.

## Extension points

- **Source plugins** use the `osint_framework.modules` entry-point group. They are
  opt-in because they execute installed code in-process. A plugin must match
  `ModuleSpec`, cannot replace a built-in name, and goes through the approval check
  in `integrations/locks.py`.
- **Import and exchange contracts** live under `integrations/`. New formats need
  explicit parsing, limits, provenance, and tests; unsupported formats should fail
  explicitly rather than guess.
- **Adapters** implement `spec` and `run(context, http)` and return a list of
  canonical findings. Keep network access inside the shared HTTP client.
- **Tests** live in `tests/`. The CI test job installs the optional security, team,
  evidence, extraction, exchange, and document extras.

## Where to start reading

1. `core/schema.py` for typed identifiers and the finding/report model.
2. `core/engine.py` for authorization, orchestration, and failure isolation.
3. `modules/native.py` or `modules/webpage.py` for an adapter.
4. `core/correlator.py` for the exact graph.
5. `report.py` for the self-contained HTML report.
6. `cli.py` for the operator-facing commands.
7. `tests/` for the expected behavior and safety checks.

## Production boundary

The [project specification](project-spec.md) lists what remains deployment work:
live acceptance tests with operator keys and approved targets, upstream binary
version pinning, packaging on additional operating systems, deployment-specific
retention and backups, independent security review, and remote TLS/SSO/MFA or
distributed workers for a multi-user service.

The framework does not provide whole-internet search, identity verification, face
matching, raw breach-data distribution, authentication bypass, or automatic person
merging.
