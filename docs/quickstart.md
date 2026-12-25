# Quickstart

This is the current quickstart for the v0.14.x release line. The older
[v0.6 guide](quickstart-v06.md) is kept for history.

## Requirements

- Python 3.11 or newer.
- Windows, Linux, or macOS for the CLI. The desktop uses PySide6 and needs the
  desktop extra.
- Network access only for the sources you choose. `osint demo` is fully offline.
- Optional: Tesseract for image OCR, and provider keys for opt-in adapters.

## Install from source

```powershell
git clone https://github.com/nimeshupadhyay12/osint-framework.git
cd osint-framework
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[desktop,crawler,exchange,documents,security,team]"
```

On Linux or macOS, activate with `source .venv/bin/activate`. For CLI-only use,
install with `python -m pip install .` instead of the extras above. If shell
activation is disabled, invoke `.venv/Scripts/osint.exe` (Windows) or
`.venv/bin/osint` (Linux/macOS) directly. `python -m osint_framework` is
equivalent.

## First run

```powershell
osint --version
osint sources
osint doctor
osint demo
```

`osint --version` prints the installed version on one line and exits, which is
handy to include in issue reports.
`osint sources` lists the available adapters. `osint doctor` checks local setup and
the last saved source outcomes without contacting providers. `osint demo` is
synthetic and fully offline. It writes HTML, JSON, and graph exports under
`demo-report/synthetic-demo/`.

Research commands require first-launch policy acceptance. Run `osint init` and read
the policy. The deliberate noninteractive form is `osint init --accept-policy`.

## Run an authorized query

```powershell
osint run example.org --type domain --purpose "Authorized asset inventory CASE-001" --authorized
```

Use only identifiers and sources within your authorized scope. A statement of
authorization cannot verify your legal basis. For a free-source-only run:

```powershell
osint run example.org --type domain --free-only --purpose "Authorized free-source review" --authorized
```

## Open the desktop

```powershell
osint desktop
```

The desktop provides the workbench, saved cases, local reports, and the focused
phone window. The synthetic case button uses invented data and performs no network
lookups.

## Where outputs go

- `reports/` — per-run HTML, JSON, GraphML, and preserved evidence files.
- `demo-report/synthetic-demo/` — offline demo output.
- `.osint-state/` — audit database, pacing state, source health, and cases by
  default.
- `--state PATH` — share audit and pacing state across invocations that should use
  the same limits.

Reports can contain personal data. Treat report directories, cases, and backups as
sensitive local files.

## Troubleshooting

| Symptom | Check |
|---|---|
| A source is `skipped` | Run `osint doctor`; a required key or optional dependency may be missing |
| A source is `rate_limited` | Wait for the provider cooldown or inspect the pacing state |
| A source is `error` | Read the module message, check the provider status, and retry if appropriate |
| A source is `empty` | Review the scope and source coverage; empty is not proof of absence |
| The desktop will not start | Reinstall with the `desktop` extra and run `osint doctor` |
| OCR is unavailable | Install Tesseract separately and select the required language data |

## Next steps

- [Architecture](architecture.md) — how collection, correlation, and reports fit
  together.
- [FAQ](faq.md) — scope, data handling, and limitations.
- [Roadmap](roadmap.md) — near-term work and explicit non-goals.
- [Shell completion](shell-completion.md) - optional command and flag completion for bash, zsh, fish, and PowerShell.
- [Full README](https://github.com/nimeshupadhyay12/osint-framework#readme) — source
  catalogue, integration contracts, and advanced workflows.
