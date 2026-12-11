# Workstation handover — 0.14.0

Open the main `osint-framework` folder and double-click **Launch OSINT.cmd** for your own investigations. This is the current application. Use **Start Personal Test.cmd** only if you want the separate fictional trial. The [regular research instructions](release-v013.md#run-a-real-public-source-trial) still apply.

## What changed

- **Organization review:** Home → Open research desk → Methods and next questions → Review possible organization matches. The tool compares up to 100 organization or LEI records already in the selected case. It shows citations and conflicting LEIs/jurisdictions. Person names, phone numbers, emails and profiles are excluded from this matching workflow. Nothing is merged automatically. Review originals, then use the existing reversible display-group review if justified.
- **Local image comparison:** Home → Local archives and media → Compare images in a local folder → Choose file (opens a folder chooser). Supply 1–50 images in one directory, totaling at most 100 MB. Results separate byte-identical files from perceptual similarity candidates; low-information hashes are excluded. No images are uploaded. Perceptual candidates do not establish who or where an image depicts, authenticity or original publication. Up to 200 matching pairs are displayed; truncation is explicit.
- **Assistant review warnings:** cited interpretations flag numeric tokens absent from their source excerpts and possible loss of negative/qualifying wording. These are conservative heuristics. All interpretations remain unverified until analyst review; a clean warning list is not an entailment verdict.
- **Reliable historical comparisons:** changed search terms, language editions or collection limits now prevent evidence-absence comparisons. A missing result under different scope is not treated as disappearance.
- **Research evaluation:** a reusable manifest-driven evaluator checks organization candidates, literal quotation/citation validation and collection-scope comparisons. Its 28 bundled cases are manually labelled fictional development fixtures. Supply an independently labelled dataset for a real pilot; bundled scores do not measure internet recall or identity accuracy.
- **Recovery validation:** an abruptly exiting worker process is tested against committed checkpoint state. Original request usage, a captured page and completed results survive. Expired jobs require an explicit reviewed resume.

Commands from the project folder:

```powershell
.\.venv\Scripts\osint.exe organization-candidates YOUR-CASE-ID
.\.venv\Scripts\osint.exe media-duplicates "C:\path\to\images"
.\.venv\Scripts\osint.exe research-benchmark --out research-evaluation.json
.\.venv\Scripts\osint.exe research-benchmark --dataset your-labelled-dataset.json --out pilot-evaluation.json
```

The optional team API, local model, page collectors, archive replay and integrations remain optional parts of the same application. Their usage is documented in the [0.12 runtime guide](release-v012.md) and [0.13 workflow guide](release-v013.md). These historical documents describe shared functionality; they are not separate installed applications.

## Your preserved investigation

An extracted 0.13 application copy contained one saved case, two stored reports and six report exports. Before removing that duplicate program, its databases and referenced artifacts were backed up and restored with verification. The exported files were also copied and hash-compared.

Your preserved data is in `workspaces/recovered-v013`. Double-click **workspaces/recovered-v013/Open Cases.cmd** to open it using the current application's executable. The verified recovery snapshot is under `.osint-backups/recovered-v013-20260929`. These directories contain your data, not an old application installation, and are excluded from release packages.

Your regular main workspace, source credentials and optional runtimes are retained. You do not need to extract another source ZIP on this workstation. The ZIP is for transfer or installation elsewhere.

## Plan completion boundaries

The approved plan explicitly covers bounded public-source investigation, organization research and consented exposure auditing. It calls for assessing all 50 repositories and selectively integrating useful capabilities, not all-tool feature parity. Voice was deferred. Automatic personal dossiers, CAPTCHA/access-control bypass, complete internet coverage and guaranteed identity resolution were not part of that approved scope.

The [completion register](plan-status.md) separates implemented functionality from acceptance. Independent user trials, representative held-out research accuracy, organizational legal/security acceptance, real PostgreSQL/identity-provider deployment, sustained production-load tests and operational recovery drills remain external completion gates. Local development cannot honestly sign those off. Read the [validation record](validation-v014.md) for the checks actually performed.
