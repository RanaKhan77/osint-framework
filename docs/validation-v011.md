# v0.11 validation record

Local Windows verification, 23–25 September 2026. Original approved plan: `approved-plan.txt`. Completion status: `plan-status.md`.

## Results established

- Full regression suite on 25 September: **442 passed, 2 skipped**, 14 warnings, 128.74 seconds. Skips were optional real Chromium execution and an unconfigured PostgreSQL integration server.
- The Chromium synthetic execution test was separately enabled on 23 September and passed with access to the already installed browser executable. The initial sandbox attempt could not access that executable; it was an environment permission failure, not a passing test.
- After the final scrollable-desk, catalogue and stopping-suggestion changes: **37 targeted tests passed**, 2 warnings. The additional regression verifies that failed or differently scoped runs do not imply exhausted research.
- Final queue review found that one-shot jobs inherited a default schedule interval. Normalizing it to zero allows explicit resume while scheduled jobs remain excluded; the queue/recovery regression set passed **11 tests** after this correction.
- Ruff, `pip check` and the repository credential-pattern scan passed. The latter is a small local scanner, not an independent security audit.
- New regression coverage includes encrypted checkpoint persistence, scope/lease isolation, original HTTP budget preservation, recovery cache reuse, bounded GET retries, nonexecution of completed sources, review revisions/reversals, case ACLs, retention/backup/deletion, broken model citations/quotations, archive integrity/path rejection, redaction and desktop command/research-desk interactions.
- Public reference checks on 23 September succeeded: DNS (8 findings), RDAP (1), GitHub repository search (10). These used built-in public reference identifiers, not a live person's number. They establish those lookups only.
- Public GitHub metadata was obtained for all 50 shortlisted repositories. See `repository-metadata-v011.json`; this does not certify upstream code, license compatibility or dependencies.
- Short synthetic concurrency probe: **90 requests, zero failures, 3 clients**, 31.20 seconds; median 31 ms, p95 78 ms; audit chain valid. This is a local ASGI TestClient/SQLite exercise, not sustained HTTP/TLS or production-load testing. Raw result: `pilot-workload-v011.json`.
- Synthetic Home and research-desk screenshots were rendered and visually inspected. No existing user case was deleted or converted.

## Installed release checks

The 0.11 wheel is installed non-editably in the project's existing `.venv`. Installed release verification passed for offline planning, deterministic assistance, query variants, redacted export, source catalogue, cases, reports, audit, encrypted queues, signed evidence, local extraction, STIX/MISP, document handling, authenticated loopback API and desktop rendering. The temporary API was stopped after verification. Final source/package checks also compare Python/JSON files against the installed wheel and validate release checksums and private-data exclusions.

## Limits

No PostgreSQL server, external identity provider, local language model or FFmpeg executable was configured for native validation. Model transport/schema and media input guards were fixture-tested only. No new dependency vulnerability scan or SBOM was generated. Representative accuracy evaluation, full archive replay, broader provider/connector coverage, sustained deployment load and independent security review remain open. A passing local test count does not establish agency readiness.

Release tests use temporary or `.release-check` workspaces. Source archives exclude private cases, credentials, audit state and live evidence. Case database additions are additive; external report/artifact files still require separate backup and retention.
