# 0.12 validation record — 27 September 2026

This record separates implemented behavior, local validation and external acceptance. It is not an agency certification or evidence of whole-internet coverage.

## Checks completed during implementation

- Final full regression run with the native Chromium check enabled: **473 passed, 1 skipped**, in 139.47 seconds. The sole skip is the unconfigured real PostgreSQL server. Focused UI, dependency-rebuild, assistant-context, archive and recovery checks also passed. Deprecation warnings from optional dependencies remain; the archive string escape warning observed during that run was removed before packaging.
- Native GLEIF, Crossref and USAspending lookups for **Microsoft Corporation** each returned three bounded organizational/publication/award candidates on 27 September. An earlier Wikimedia Foundation query returned empty GLEIF, successful Crossref and a USAspending timeout. Both observations are retained; provider behavior can vary.
- Actual Ollama **0.34.4 / qwen3:4b** on this workstation: final synthetic extraction took **57.2 seconds**, verification **59.2 seconds**. Both cited the two relevant fictional revenue/correction records; neither cited the injected-instruction negative control. Verification supplied interpretations without model-selected quotes, so the application now attaches the stored source excerpt for every cited interpretation. This is a three-record smoke test, not a held-out accuracy study or proof of semantic support.
- Native FFmpeg test creates a two-scene synthetic video, extracts timestamp samples and detects its scene transition. Local image inspection is exercised through the desktop process boundary with the vault passphrase excluded from the child's environment.
- Native WACZ export validates resource digests and preserved text; the upstream Windows ZIP-path issue is handled without modifying upstream source code. Actual Chromium/ReplayWeb.page displayed the expected archived fixture. The replay fixture made no external requests; separate server tests exercise host checks, invalid paths, byte ranges and changed asset hashes.
- SQLite recovery tests cover plaintext and encrypted captures, unavailable original files, unchanged report hashes, resnapshotting a restored workspace, tampered content and path traversal. This does not test a physical power failure or restore organization credentials.
- All 50 shortlisted repository root-file reviews are published with retrieved license/dependency file hashes and references. Upstream code was not executed as part of that review.
- Main application Python advisory scan and repaired isolated archive Python advisory scan report **no known vulnerabilities** on 27 September. Both environments pass dependency compatibility checks. The archive runtime required a documented metadata-only CDXJ wheel rebuild to remove an obsolete IDNA pin; see [the repair record](archive-runtime-review.md). Browser, model and native decoder binaries need their own continuing security review.
- Ruff and the credential-pattern scan passed. Generated desktop screenshots were inspected; the Home view exposes the new local archive/media panel without clipped controls.
- Installed, non-editable **0.12.0 wheel** validation passed: CLI and desktop rendering, local phone fixture, case reports/audit, Scrapy/STIX/local documents, encrypted queue, signed evidence bundle, MISP export, retention, backup/restore, and an actual authenticated loopback HTTP API with search and token revocation. The temporary API was stopped after the check. The installed module count is 41 and the repository register contains 50 content reviews.

## Reproduction

From the project folder, with the development and optional test dependencies installed:

```powershell
$env:PYTHONPATH = 'src'
$env:OSINT_TEST_BROWSER = '1'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp .\.release-check\NEW-UNUSED-TEST-DIRECTORY
.\.venv\Scripts\python.exe -m ruff check src tests scripts
.\.venv\Scripts\python.exe scripts\check_secrets.py
.\.venv\Scripts\python.exe -m pip check
.\.tools\wacz\Scripts\python.exe -m pip check
```

Use a new disposable test directory: pytest owns and may clear its base directory. An initial elevated final-suite attempt could not access the existing Windows user temporary pytest directory. A fresh workspace test directory resolves that environment issue. An archive guard also briefly depended on an uninstalled packaging helper; it now uses a bounded standard-library version check and is covered by the native archive test.

The implementation test outputs are in the local `.release-check/research-expansion` directory, excluded from redistribution. Release artifacts include the source tests, usage guide, source-review inventory and a Python CycloneDX SBOM. Private evidence, credentials, local runtime/model files and workspace databases are excluded.

## Acceptance still outside these checks

The real PostgreSQL deployment and organization identity provider/MFA are not configured here. Mock identity tests and a local authenticated SQLite HTTP service do not validate those systems. Representative recall/false-association evaluation, long-duration HTTP/TLS load, independent security review, operational recovery targets and an unaided new-user usability trial remain open. See [the plan register](plan-status.md) and [professional pilot](professional-pilot.md).
