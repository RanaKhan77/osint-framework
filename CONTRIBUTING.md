# Contributing

Thanks for helping improve OSINT Correlation Framework. Open a focused change with a fixture-backed source contract.

## Before you start

- Read `ETHICS.md`.
- Open an issue or discussion before a non-trivial change so the approach can be reviewed.
- Report vulnerabilities privately through GitHub Security Advisories, not public issues.
- Never commit credentials, real personal exports, query logs, or evidence from real cases.

## Source and import changes

State the upstream source/version, official API or terms reference, required environment variables, maximum request rate, passive/direct activity, expected input, output schema, attribution obligations, and declared `legal_basis`.

Add tests for successful observations, negative/unknown distinctions, malformed payloads, scope boundaries, and safe failures. Use synthetic fixtures.

Do not add login scraping, anti-bot workarounds, automatic pivots, unrestricted subprocess flags, or unlimited rates. New imports must identify a concrete upstream export version. A researched catalog entry is not an implementation. Do not silently discard unsupported formats or overstate confidence.

## Development setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,security,team,evidence,extraction,exchange,documents]"
```

On Linux or macOS, activate with `source .venv/bin/activate`.

For desktop or browser changes, add the `desktop` and `browser` extras and install the Playwright browser:

```powershell
python -m pip install -e ".[desktop,browser]"
python -m playwright install chromium
```

## Checks

```powershell
python -m pytest -q
python -m ruff check src tests scripts
python scripts/check_secrets.py
python -m osint_framework benchmark
python -m build
```

The WACZ round-trip test is skipped unless the isolated packager is installed with `scripts/setup_archives.ps1`.

## Pull requests

- Keep each pull request focused and describe the user-visible behavior.
- Add or update tests for behavior changes.
- Update `CHANGELOG.md` for user-visible changes.
- Preserve the audit trail and provenance rules; do not weaken authorization, request bounds, or evidence handling.
- If a change affects the security model, update `SECURITY.md` as part of the same pull request.

## Documentation

Documentation lives in `docs/`. Add new user-facing guides there and link them from `docs/index.md`.
