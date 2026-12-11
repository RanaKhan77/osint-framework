# 0.12 workstation guide

Use the existing project folder. Cases and evidence remain in their existing locations. The source archive excludes case data, credentials, downloaded models and optional tool environments.

## Start and try a safe example

1. Double-click **Launch OSINT.cmd** in the project folder. This starts the installed desktop application.
2. On Home, choose **Explore an offline demonstration**. It creates an explicitly fictional case without contacting a provider.
3. Open **Evidence**. Select an observation or a graph connection to see its source, collection date, metadata and analyst review history. Grouping related organizational/document nodes is a reversible display action.
4. Open **Research desk**. Ask `What does the synthetic website publish?` and choose **Review case evidence** for deterministic, local citation review.
5. To use the installed language model, first double-click **Start Local Assistant.cmd**. In Research desk, use **Preview model context**, select Verify/Compare/Extract/Plan/Draft, then **Run local model**. The configured model is `qwen3:4b`; analysis may take a minute or longer on this CPU. Cancel is available. Quotations and citation IDs are checked; model interpretations remain unverified until you review them. Nothing is saved as an assessment automatically.
6. On Home, enter `Research "Microsoft Corporation" publications using 12 requests`. Review the interpreted question, selected sources and budgets before collection. GLEIF, Crossref and USAspending provide organizational search candidates without API accounts. The successful Microsoft reference check is not a claim of complete corporate coverage.
7. Enter a descriptive purpose, review authorization and run the plan. Read each source's status: successful, empty, failed, skipped, rate-limited or cancelled. Empty results establish no absence beyond the bounded lookup. Additional page collection needs exact permitted hosts and a permission reference.
8. Use **Assessment** to save your own cited interpretation, competing explanations and unanswered questions. Use the research desk's next-question and citation-tracing tools to decide what to review next.

A domain such as `example.org` or the offline demonstration is a clearer first test than a phone number. Local phone metadata cannot identify a subscriber or discover private account details. Public profile imports remain explicit, local, source-cited records.

## Local archives and media

Home → **Local archives and media** offers archive text inspection, offline browser replay, image metadata/hash inspection and video scene frames. Select a file, choose the action, and run it. Frame extraction asks where to create a new output folder. Results are not silently imported into a case. On Windows, Cancel stops the tool process and its decoder/browser children; a partial output folder can remain for inspection.

Replay uses pinned local ReplayWeb.page assets and an ephemeral Chromium session. It can display captured responses only. Missing resources stay missing. External browser destinations are blocked using routing, a dead proxy and DNS restrictions; this is not a substitute for an independently assessed OS sandbox.

WACZ export is available through the CLI:

```powershell
.\.venv\Scripts\osint.exe archive-export .\reports\RUN\report.json .\case-capture.wacz .\reports --state .\.osint-state
.\.venv\Scripts\osint.exe archive-replay .\case-capture.wacz
```

Replace `RUN` with a saved run directory. Encrypted reports retain their `.enc` filename and require the original unlocked vault credentials. Selected original HTTP headers/status are preserved where captured; older artifacts without those fields are resource records. Cookies and authentication headers are omitted.

## Back up case state and captured evidence

Stop workers and resolve running jobs first. Use a new output directory, outside the state directory:

```powershell
.\.venv\Scripts\osint.exe workspace-backup create .\backup-with-evidence --state .\.osint-state --evidence-root .\reports
.\.venv\Scripts\osint.exe workspace-backup verify .\backup-with-evidence
.\.venv\Scripts\osint.exe workspace-backup restore .\backup-with-evidence .\recovered-state
```

The backup includes SQLite state and every artifact referenced by saved reports, within the explicit evidence root. It fails if a referenced artifact is missing, corrupt or out of scope. Limits: 500 MB total, 2,000 reports and 2,000 distinct artifact paths. Encryption is retained. Restoration preserves immutable report payloads and their hashes, uses a relocation index for artifacts, and cancels queued jobs. Use the returned recovered state directory as the evidence root when exporting restored artifacts.

Without `--evidence-root`, the command makes a database-only backup. Unreferenced report exports, original imports, credentials, downloaded models and incomplete crawl caches need separate storage/recovery procedures. PostgreSQL needs its own database backup procedure.

## Fresh workstation optional setup

The current workstation already has the optional model, archive and video runtimes. A source ZIP does not redistribute them. From the project folder on another Windows workstation:

```powershell
.\.venv\Scripts\python.exe -m pip install ".[media,browser,evidence]"
.\.venv\Scripts\python.exe -m playwright install chromium
powershell -File .\scripts\setup_archives.ps1
.\.venv\Scripts\python.exe .\scripts\setup_replay.py
.\.venv\Scripts\python.exe .\scripts\setup_local_model.py
```

The model installer downloads several gigabytes. It configures loopback Ollama with cloud disabled; the application rejects remote model aliases before sending evidence. No cloud assistant is configured. Keep the runtime/project folder private and apply workstation access controls.

Local-model mode controls assistant transmission; it does not disable Windows folder synchronization. This project is under OneDrive. For strictly workstation-only evidence storage, use a workspace/report directory outside synchronized folders and apply your organization's storage policy.

The archive installer preserves the upstream CDXJ code but rebuilds its wheel's obsolete IDNA constraint so security-fixed IDNA can be installed. See [archive runtime review](archive-runtime-review.md). Use the installer rather than installing unmodified `wacz` into the application environment.

## Honest completion boundary

This release is a working workstation implementation, not whole-internet coverage, parity with every shortlisted repository, or a government-certified deployment. See [plan status](plan-status.md) for limited features and [professional pilot](professional-pilot.md) for independent accuracy, usability, sustained load, identity-provider and deployment-security acceptance.
