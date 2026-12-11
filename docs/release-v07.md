# v0.7 usage and validation

This release adds reviewed follow-ups, provider diagnostics, measurable extraction checks and bounded case reads. It supports 33 source modules and 16 import contracts. A module being present does not mean its provider is available or its API account is configured.

## Start and use follow-ups

1. Close the previous app window and double-click **Launch OSINT.cmd** in the project folder. Check that the header says **VERSION 0.7**.
2. Start with **Try synthetic case**, or run an authorized identifier lookup with a purpose and compatible sources.
3. Select the saved case. Open **Reviewed follow-ups** and click **Find follow-ups in selected case**. This step only reads local evidence.
4. Select a proposal. Inspect its source, evidence URL, relation, confidence and original subject. A suggested identifier is a lead, not a verified identity.
5. Enter a reason of at least eight characters. Choose **Approve selected and queue** or **Reject selected**.
6. Open **Jobs and schedules** and choose **Process one due job**. This processes the oldest due job; inspect the queue first if other work is pending. Review the saved results in the case tab.
7. Generate proposals again after reviewing new evidence to continue the investigation. Each new query requires its own approval.

Approvals use ready no-key sources with a 30-request budget. Page scraping and installed executables require the manual collection workflow and its scope/setup. The team API also enforces its server source allowlist and case access roles. Rejected evidence, marked STIX intelligence and MISP attributes cannot automatically become outbound follow-ups. Duplicate approval cannot enqueue a second job. There is a 500-proposal cap per case; reviewed proposals are retained.

CLI equivalents from the project directory:

```powershell
.\osint.ps1 followups CASE_ID --propose
.\osint.ps1 review-followup CASE_ID FOLLOWUP_ID --approve --reason "Authorized related domain investigation"
.\osint.ps1 jobs worker --once
```

Omit `--approve` to reject a pending proposal. Use `--state PATH` consistently for a different workspace. A worker must be running for queued work to execute.

## Provider reliability

**Sources and credentials** shows the latest recorded provider outcome. Missing credentials are setup failures, and empty results do not prove absence. Three consecutive errors/rate-limit outcomes pause that source for 15 minutes. Successful later runs reset the failure count. This is operational health, not a source-truth score.

```powershell
.\osint.ps1 source-health
.\osint.ps1 research-plan example.org --state .osint-state
# Explicit live diagnostics use public reference identifiers, not case targets:
.\osint.ps1 check-providers dns,rdap --authorized
```

Run `init --accept-policy` in a new state directory before live checks. Checks allow up to eight sources and five HTTP requests per source. Some input types have no reference contract and return `not_tested`. External runners and direct page collection are excluded. There is no background monitoring unless you run these commands yourself. Accounts, subscriptions and quotas remain provider-specific.

## Benchmarks and case scale

```powershell
.\osint.ps1 benchmark --out benchmark.json
.\osint.ps1 benchmark --dataset my-labels.json --out my-results.json
.\.venv\Scripts\python.exe scripts\benchmark_cases.py --runs 250 --out scale.json
```

The bundled `src/osint_framework/data/benchmark-v1.json` is the custom dataset template. It exercises eight synthetic import cases including scope boundaries, duplicates, negative results and rejected input. The evaluator computes object-extraction precision, recall and F1; it exits nonzero on mismatches. CI runs the same benchmark. The default fixture achieved TP=7, FP=0, FN=0; this small result does **not** establish internet coverage, provider truth or person matching accuracy. A representative independently labelled field dataset remains necessary.

The local Windows measurement used 250 reports/2,000 findings in a roughly 5.2 MB SQLite database. Filtered search returned 50 results with an explicit truncation flag in 0.357 seconds, with a 514,177-byte Python allocation peak during search. This excludes setup, process RSS, encrypted workloads, concurrent clients and PostgreSQL.

Report reads now stream, and summary pagination avoids decoding reports. Aggregate operations fail explicitly above 64 MB of stored payload or 2,000 reports; full evidence aggregation caps at 10,000 distinct findings. History caps at 10,000 records per table and 32 MB total stored text. Filtered search retains only its bounded matches but still scans reports; this is not a full-text search index or an unlimited large-case solution. Team API: `GET /cases/{id}/report-summaries?limit=100&offset=0`.

## Optional gau integration

The existing gau import contract remains available without installing gau. To execute it, install a reviewed [upstream gau release](https://github.com/lc/gau), put its executable on PATH and set `OSINT_GAU_SHA256` to its reviewed SHA-256. Verify the release provenance before trusting its hash. **Sources and credentials** reports setup gaps; select `gau_runner` explicitly in manual domain collection.

The wrapper uses only Wayback, one worker, zero retries, a 10-second request timeout and a 90-second total process limit. It isolates configuration, omits provider secrets from the child environment and bounds output. The upstream process has its own networking and cannot share the Python client's HTTP request counter. Wrapper behavior is covered by subprocess fixtures; a real gau executable has not been validated in this environment. Flags follow the [upstream README](https://github.com/lc/gau#usage).

## Optional team deployment checks

Set `OSINT_ACCEPTANCE_TOKEN` transiently to an existing authorized service token, then run:

```powershell
.\osint.ps1 deployment-check https://your-osint-service.example
Remove-Item Env:OSINT_ACCEPTANCE_TOKEN
```

Only HTTPS and explicit loopback HTTP origins are accepted. Probes check health, anonymous denial, invalid-token denial, authenticated access and rejection of an unrelated browser Origin. They follow no redirects and do not retain case bodies or emit the token. A pass is a small HTTP/auth acceptance check, not a penetration test or TLS configuration audit.

The Compose template now bounds memory, CPU and process counts, adds an init process, caps restarts and rotates application logs using [Compose service settings](https://docs.docker.com/reference/compose-file/services/). Validate those settings on your deployment host. Real PostgreSQL, Docker, external identity-provider MFA, OpenCTI transfer, backup/restore recovery and concurrent production load still need environment-specific acceptance tests.

## Validation scope

The local full suite passed 344 tests with one PostgreSQL integration test skipped because its test server was not configured. Lint, credential-pattern checks and dependency consistency passed. Synthetic metrics and mocked provider tests establish repeatable behavior within their fixtures; they do not certify all websites, real-world identity resolution or an independent security audit. See the release validation record for installed-package checks.
