# 0.14 workstation release validation — 29 September 2026

Version **0.14.0** is installed in the main workstation environment. The regular **Launch OSINT.cmd** launcher uses this installation. This record establishes the checks below; it does not certify an organization’s production deployment.

## Completed checks

- Full regression suite with native Chromium enabled: **496 passed, 1 skipped**, **209.142 seconds**, zero failures/errors. The skipped test requires a configured real PostgreSQL server. Evidence: `.release-check/v014-full.xml`.
- Added regression coverage exercises cited organization candidates, exclusion of person records and rejected evidence, conflicting LEI/jurisdiction flags, changed collection scopes, local image comparison and malformed images, deliberately wrong benchmark labels, and assistant numeric/qualification review warnings.
- Abrupt-worker recovery uses a real child process that exits with code 73 after committing a checkpoint. Request reservations, a saved page and completed source results survive; expired jobs require explicit resume and exhausted budgets remain enforced. This does not simulate disk failure or every crash boundary.
- The installed research evaluator passed all **28 manually labelled fictional development cases**. Organization candidate fixtures contain six true-positive pairs, zero false positives and zero false negatives. These numbers measure only these development fixtures, not field accuracy, semantic entailment or internet recall. Dataset SHA-256: `d1fa7eb37e8b824c71199e7d3ecea6a4d0ba90649d56a1d08796569c5bfa2ed7`.
- The noneditable installed **0.14.0 wheel** passed CLI, case reports/audit, synthetic phone metadata, organization-review entry point, research evaluation, desktop rendering, Scrapy/STIX, Scrapling and Trafilatura extraction, local document import, WARC export, encrypted queue, signed evidence bundle, MISP export, retention, backup/restore, authenticated loopback API/search and token revocation. The temporary API server was stopped. Evidence: `.release-check/v014-installed`.
- Real loopback HTTP read workload: **60/60** requests returned HTTP 200 across **3 clients** in **35.344 seconds**. Median response-header latency was **47 ms**, p95 **125 ms**. Health, anonymous rejection, invalid-token rejection, authenticated access and browser-origin rejection checks passed. This is a bounded read check, not sustained production capacity, TLS, PostgreSQL or write-contention validation.
- Installed `media-duplicates` command correctly identified a byte-identical image pair with zero network requests. Synthetic desktop research screens were regenerated and the research desk was visually inspected. The personal-trial generator produced all four fictional scenarios with a valid audit chain; unaided human trial acceptance remains pending.
- Ruff, credential-pattern scanning and `pip check` passed. The Python dependency advisory scan found **no known vulnerabilities** on this date and generated `dist/sbom-v0.14.cdx.json`. This does not assess source-code security or native browser/model/decoder binaries.

The local model and optional replay/media runtimes were retained. Their native-runtime checks are recorded in [0.12 validation](validation-v012.md). Public-provider contract checks are recorded in [0.13 validation](validation-v013.md); no new all-provider availability or accuracy claim is made by this release.

## Release and data preservation

Release artifacts comprise the current source ZIP, wheel, source distribution, dependency SBOM and SHA-256 checksums. The artifact verifier compares packaged Python/JSON files with both the source tree and installed application, checks ZIP integrity, and rejects private workspace/runtime files in the source ZIP.

The obsolete 0.6 and 0.13 extracted application copies were compared with their original release ZIPs before cleanup. Their packaged files were unchanged. The 0.13 copy contained user data: **one case, two stored reports and six exported files**. Its SQLite tables were compared with the verified backup, reports and audit chains checked after restoration, and exported files hash-compared. Recovery data is retained under `workspaces/recovered-v013`, with its snapshot under `.osint-backups/recovered-v013-20260929`. **Open Cases.cmd** in that workspace uses the current main executable.

The cleanup manifest is local at `.release-check/v014-cleanup-result.json`; it records removed obsolete release artifacts and duplicate program environments. Main case data, recovered evidence, credentials, optional runtimes, historical validation records and other projects are retained. Cleanup is scoped to this project, not a claim that every drive on the computer was searched.

## Reproduce

From the project directory:

```powershell
$env:PYTHONPATH = 'src'
$env:OSINT_TEST_BROWSER = '1'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp .release-check\NEW-UNUSED-DIRECTORY
.\.venv\Scripts\python.exe -m ruff check src scripts tests
.\.venv\Scripts\python.exe scripts\check_secrets.py
.\.venv\Scripts\python.exe -m pip check
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe scripts\verify_install.py --out .release-check\NEW-INSTALL-CHECK --desktop --integrations --operations
.\.venv\Scripts\python.exe scripts\verify_artifacts.py --installed-root .venv\Lib\site-packages\osint_framework
.\.venv\Scripts\osint.exe research-benchmark --out NEW-BENCHMARK.json
```

Use a new disposable test directory: pytest owns its base directory. The installed check uses fictional evidence and starts a temporary loopback service.

## Acceptance still requiring a real pilot

Real PostgreSQL/OIDC/MFA deployment, independent security review, representative held-out research accuracy, sustained HTTP/TLS workloads, malicious archive/parser evaluation, operational recovery drills and unaided human usability remain open. They require the intended deployment and independent reviewers; synthetic development checks cannot sign them off. See the [plan register](plan-status.md) and [professional pilot package](professional-pilot.md). Unsupported assistant interpretations still require analyst review even when their citation syntax is valid.
