# v0.8 validation — 2026-09-18

Environment: Windows, Python 3.12, Scrapling 0.4.15, Trafilatura 2.2.0, Playwright 1.63.0 and its Chromium 153 runtime.

## Regression and integration tests

- Full suite with `OSINT_TEST_BROWSER=1`: **368 passed, 1 skipped**. The skipped test requires a configured PostgreSQL server. Fourteen warnings came from upstream lxml and the FastAPI/Starlette test client.
- Real Chromium synthetic-page test: external JavaScript changed the DOM; an intercepted same-origin JSON fetch created an email link. Only the robots, seed HTML, allowed script and allowed JSON resource reached the fake framework transport. Private paths, POST, robots-disallowed resources and outside destinations did not.
- Scrapling's real parser passed CSS, XPath, missing selector and adaptive reference-relocation tests. Parsing created no implicit selector database in the isolated working directory.
- Trafilatura's real parser extracted article text and Markdown from synthetic HTML.
- Native collector tests covered exact host scope, robots refusal, page limits, finding overflow, source hashes, script exclusion from visible text, and publisher-claim labeling.
- Import tests covered Firecrawl, Crawl4AI and capture-bridge contracts, scope boundaries, failed vendor results, duplicate/conflicting captures, HTML fallback, receipt-vs-observation timestamps, and CLI export/import round trips.
- The CLI examples in `docs/release-v08.md` were executed on their packaged fixtures. Adaptive output was explicitly marked `adaptive_review_required`; article output contained extracted text.

## Live public reference check

One page of the reserved public example.org site was collected through `structured_pages`, `scrapling_pages` and `trafilatura_pages`, under an explicit exact-host scope and a six-request budget. All three sources returned `ok`, one page observation each, and preserved evidence artifacts. Run ID: `34c4c269-3f45-4d7e-b652-a6759af9ecf9`.

This validates the reference transport and extraction path. It does not establish coverage or accuracy across other sites. No real person's identifier was queried for these checks. Live artifacts and audit state remain in `.release-check` and are excluded from distribution archives.

## Static and dependency checks

- Ruff checks passed across source, tests and scripts.
- Credential-pattern checks passed.
- `pip check` reported no broken requirements.
- `pip-audit --local` reported no known vulnerabilities at audit time. The CycloneDX output is `dist/sbom-v0.8.cdx.json`. An audit result is not a guarantee that dependencies have no vulnerabilities.

## Installed release checks

The non-editable v0.8.0 wheel was installed into the local launcher environment and passed `scripts/verify_install.py --desktop --integrations --operations`. This exercised the CLI, actual Scrapling/Trafilatura parsers, repository inventory, offscreen desktop, saved case graph, audit chain, encrypted queue, signed evidence bundle, STIX/MISP and WARC exports, document import, retention planning, and a temporary authenticated loopback API with search. The test server stopped after verification. Synthetic outputs are isolated in `.release-check/v08-installed-smoke`.

## Unverified deployment areas

The Chromium test used intercepted synthetic resources, not authenticated websites. No cloud Firecrawl/Crawl4AI service, LLM account, external OSINT scanner or production PostgreSQL deployment was tested. Browser sandbox configuration is defense in depth, not a formal sandbox security audit. Parser fixtures do not measure real-world person-resolution accuracy.
