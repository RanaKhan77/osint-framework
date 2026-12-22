# Contributing to OSINT Correlation Framework

Thanks for helping improve OSINT Correlation Framework. The project is evidence-first: every contribution should preserve provenance, keep collection bounded and authorized, and avoid overstating what a result proves.

You do not need to be a security researcher or a long-time Python maintainer to help. Clear bug reports, synthetic fixtures, documentation fixes, tests, and focused code changes are all valuable.

## Ways to contribute

- Pick an open issue labeled [`good first issue`](https://github.com/nimeshupadhyay12/osint-framework/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/nimeshupadhyay12/osint-framework/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
- Improve documentation, examples, or troubleshooting notes.
- Add synthetic fixtures or tests for an existing source or import format.
- Reproduce a bug and share the smallest safe example.
- Review an open pull request, or answer a question in [Discussions](https://github.com/nimeshupadhyay12/osint-framework/discussions).
- Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/nimeshupadhyay12/osint-framework/security/advisories/new), never in a public issue.

## First contribution

1. Read [ETHICS.md](ETHICS.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
2. Find an issue that fits your interests. Comment with your intended approach so duplicate work is avoided. For a small documentation or test fix, you can open a pull request directly; for a new source, import format, or behavior change, open an issue first.
3. Fork the repository and create a branch from `main`:
   ```powershell
   git checkout -b docs/improve-contributor-guide
   ```
4. Make a focused change, run the relevant checks below, and open a pull request.
5. Link the issue in the pull request description, for example `Closes #123`.

If you claim an issue and later need to step away, leave a comment so someone else can continue. There is no penalty for asking questions or for opening a draft pull request early.

## Ground rules

- Keep collection authorized, bounded, and auditable. Do not add login scraping, anti-bot workarounds, automatic pivots, unrestricted subprocess flags, or unlimited request rates.
- Never commit credentials, API keys, real personal exports, query logs, private data, or evidence from real cases. Use synthetic data in issues, tests, fixtures, screenshots, and pull requests.
- Do not weaken authorization checks, rate limits, audit-chain verification, provenance, or evidence handling to make a test or feature pass.
- Keep each pull request focused on one logical change. Separate refactors from behavior changes when practical.
- Do not describe a catalog entry, upstream API, or planned integration as an implemented feature. A working adapter needs tests and fixtures.
- Be precise about uncertainty. A matching identifier or a search hit is a lead, not proof of identity.

## Development setup

The package requires Python 3.11 or newer.

```powershell
git clone https://github.com/nimeshupadhyay12/osint-framework.git
cd osint-framework
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,security,team,evidence,extraction,exchange,documents]"
```

On Linux or macOS, activate the environment with `source .venv/bin/activate`.

For desktop or browser changes, install the additional extras:

```powershell
python -m pip install -e ".[desktop,browser]"
python -m playwright install chromium
```

Run the offline demo to confirm the local setup:

```powershell
osint demo
```

The demo is synthetic and performs no provider requests. Research commands require a purpose and `--authorized`; see the [quickstart](docs/quickstart.md) for safe examples.

## Checks

Run the checks that cover your change. Before review, the full test suite and lint should pass:

```powershell
python -m pytest -q
python -m ruff check src tests scripts
python scripts/check_secrets.py
python -m osint_framework benchmark
python -m build
```

Useful targeted commands:

```powershell
python -m pytest tests/test_cli.py -q
python -m pytest tests/test_core.py -q
```

The WACZ round-trip test is skipped unless the isolated packager is installed with `scripts/setup_archives.ps1`. Desktop tests need the `desktop` extras; browser tests are opt-in and should use `QT_QPA_PLATFORM=offscreen` where appropriate.

CI runs the test suite on Python 3.11 through 3.13, the desktop suite on Windows, a PostgreSQL integration job, dependency audit/SBOM generation, and package builds.

## Tests and fixtures

- Add or update a test for every behavior change, including failure and unknown-result paths.
- Keep tests offline. Mock HTTP transports or use local fixtures; never call live providers from the test suite.
- Use small synthetic fixtures that contain no real personal data, real exports, or case evidence. State what each fixture represents and which upstream version or format it targets.
- Prefer testing the user-visible contract and the conservative interpretation of a result, not just the happy path.
- For a bug fix, add a regression test that fails before the fix when practical.

## Adding a source or import adapter

Before writing an adapter, open an issue with the upstream source, the intended input and output, and the safety boundary. State:

- the upstream source and version, plus official API or terms documentation;
- required environment variables and whether the source is keyless or keyed;
- maximum request rate, pagination limits, and timeout behavior;
- passive or direct collection mode, output schema, and attribution obligations;
- the declared `legal_basis` and any scope restrictions.

Add tests for successful observations, negative and unknown distinctions, malformed payloads, scope boundaries, and safe failures. Use synthetic fixtures. Do not silently discard unsupported formats or overstate confidence.

Do not add login scraping, anti-bot workarounds, automatic pivots, unrestricted subprocess flags, or unlimited rates. New imports must identify a concrete upstream export version. A researched catalog entry is not an implementation.

If a new source is added, update the source list in the documentation and [README.md](README.md) so operators can discover it.

## Documentation

- Documentation lives in `docs/`. Add new user-facing guides there and link them from [docs/index.md](docs/index.md).
- README links use absolute GitHub URLs so they render correctly on PyPI. Docs can use relative links.
- Update documentation when you change a CLI flag, environment variable, default, or status value.
- Keep claims accurate: describe what was tested, what remains deployment-specific, and what the project does not claim to do.
- Add a short entry to [CHANGELOG.md](CHANGELOG.md) for user-visible changes. If there is no current release heading, add an `Unreleased` section at the top.

## Pull requests

- Keep the title short and descriptive. Prefixes such as `feat:`, `fix:`, `docs:`, `test:`, and `ci:` are welcome but not required.
- Complete the pull request template, including the tests you ran and any checks you could not run.
- Link the issue with `Closes #123` when the change resolves it.
- Include screenshots or a short recording for desktop or UI changes.
- Do not include unrelated formatting, generated files, or secrets. Do not force-push after review unless a maintainer asks you to.
- A maintainer will review the change and may ask for tests, a smaller scope, or documentation updates. CI must pass before merge.

## Getting help

Use [Discussions](https://github.com/nimeshupadhyay12/osint-framework/discussions) for usage questions, design ideas, and contribution questions. Use [GitHub Security Advisories](https://github.com/nimeshupadhyay12/osint-framework/security/advisories/new) for vulnerabilities. Please follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) in every interaction.
