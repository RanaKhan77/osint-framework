# 0.13 validation record — 28 September 2026

This release is ready for personal workstation testing. These checks do not establish production readiness, identity accuracy or whole-internet coverage.

## Completed checks

- Full regression suite with native Chromium enabled: **488 passed, 1 skipped**, in **184.66 seconds**. The skipped test requires a real configured PostgreSQL server. Sixteen dependency deprecation warnings remain. The only later application edit aligned fictional-test instructions with the visible **Evidence** and **Reports** sidebar labels.
- Fifteen added scenario checks cover composite topic selection, incompatible/local scope, invalid search terms, exact preview/execution agreement, Unicode query provenance, result deduplication, retained evidence after request-budget exhaustion, mismatched media hashes, untrusted source URLs, explicit hash disclosure, desktop controls, fictional trial isolation and read-only HTTP/auth behavior.
- Public reference query on **Wikimedia Foundation**: Wikipedia returned **18** deduplicated candidates and Crossref **17** observations, each using two requests and retaining both original and `annual report` query provenance. These counts are source responses, not adjudicated relevant results.
- Wikimedia Commons returned one candidate when a hash from its public file index was queried again. This validates the live index contract. No source file was uploaded or downloaded in that round-trip; local hashing, malformed responses and empty results are covered by fixtures.
- The noneditable installed **0.13.0 wheel** passed CLI, case reports/audit, synthetic phone, desktop rendering, Scrapy/STIX/document extraction, encrypted queue, signed evidence bundle, MISP export, retention, backup/restore, authenticated loopback API/search and token-revocation checks. The temporary API was stopped.
- Real loopback HTTP workload: **60/60** authenticated reads returned HTTP 200 across **3 clients**, over **35.781 seconds**; median response-header latency **62.0 ms**, p95 **141.0 ms**. Health, anonymous rejection, invalid-token rejection, authenticated access and cross-origin rejection preflight checks all passed. These are bounded read timings on this workstation, not sustained capacity, TLS, write-contention or PostgreSQL measurements.
- The installed trial generator created all four fictional cases and verified the audit chain. The generated user checklist stays **pending** until a person performs the trial.
- Ruff, credential-pattern scanning and dependency compatibility passed. The installed Python dependency advisory scan found **no known vulnerabilities** on 28 September and generated `dist/sbom-v0.13.cdx.json`. This is not a source-code audit or an assessment of native browser/model/decoder binaries.
- The expanded desktop view was rendered and inspected at 1280×950. Optional topics and search terms fit the scrollable research form; source preview and long forms remain scrollable.

The local model, replay assets and media/archive runtimes were not reinstalled. Their previous native validation is recorded in [0.12 validation](validation-v012.md); new broad model-accuracy or adversarial-corpus acceptance is not claimed here.

## Reproduce

```powershell
$env:PYTHONPATH = 'src'
$env:OSINT_TEST_BROWSER = '1'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp .release-check\NEW-UNUSED-DIRECTORY
.\.venv\Scripts\python.exe -m ruff check src scripts tests
.\.venv\Scripts\python.exe scripts\check_secrets.py
.\.venv\Scripts\python.exe -m pip check
```

Pytest owns its base directory; always use a new disposable location. To check an installed wheel, remove `PYTHONPATH` from the process environment first and use:

```powershell
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe scripts\verify_install.py --out .release-check\NEW-INSTALL-CHECK --desktop --integrations --operations
.\.venv\Scripts\python.exe scripts\verify_artifacts.py --installed-root .venv\Lib\site-packages\osint_framework
```

Local implementation records are `.release-check/v013-full.xml`, `v013-public-reference/result.json`, and `v013-installed/http-workload.json`; they are excluded from redistribution. The release includes this summary, source tests, dependency SBOM and checksums. Its personal trial is reproducible from **Start Personal Test.cmd**.

## Still outside acceptance

Real PostgreSQL/OIDC/MFA deployment, independent security review, representative held-out relevance/false-association evaluation, malicious archive/parser trials, operational recovery drills and unaided user testing remain open. The [completion register](plan-status.md) also records deliberate capability limits, including exact typed entity grouping and bounded source coverage. No external approval is implied by passing local tests.
