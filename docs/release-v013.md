# Personal testing guide — 0.13.0

This release is a working workstation test candidate. The [completion register](plan-status.md) records the limits and remaining professional acceptance work. No accounts or API keys are required for the offline trial.

## Start here on this workstation

1. Close any older OSINT window before opening the updated application.
2. Open the `osint-framework` folder and double-click **Start Personal Test.cmd**.
3. Wait while four fictional cases are created. A fresh folder is created under `personal-tests`; existing cases are not changed.
4. In the desktop case selector, choose **TEST · Publication, copy and correction**.
5. Open **Evidence**. Select an observation or relationship and read its excerpt, source, date and review history.
6. Open **Reports**. The example has a mixed conclusion with supporting evidence and counterevidence. Open **Research desk** to see the recorded contradiction and follow-up questions.
7. Try the other three TEST cases. The generated `personal-tests/trial-…/index.html` contains their exact expected results. Open that file in your browser alongside the desktop.
8. Record `pass`, `fail`, or `unclear` and your notes in that trial's `my-results.json`. That file starts pending; creating fixtures is not a passed user acceptance test.

The four cases cover copied publication evidence and a correction, shared infrastructure without an ownership inference, reserved fictional phone-number metadata, and a local document with hash/excerpt provenance. They make no provider requests. The document input is also saved in the trial's `inputs` folder for re-importing.

Use **Launch OSINT.cmd** to open your regular workspace. Each personal-test launch creates a separate trial. Reopen an existing trial from PowerShell with:

```powershell
.\.venv\Scripts\osint.exe desktop --state "personal-tests\YOUR-TRIAL\state" --out "personal-tests\YOUR-TRIAL\reports"
```

For strictly local storage, keep evidence outside OneDrive and other synced folders. The local-model setting controls AI requests; it does not control operating-system synchronization. You can choose a separate trial path:

```powershell
.\.venv\Scripts\python.exe scripts\personal_test.py --out "C:\YOUR-LOCAL-FOLDER\osint-trial"
```

## Run a real public-source trial

1. Choose **Start guided research**. Enter **Wikimedia Foundation**, type **name**, and a purpose such as `Public organization source evaluation`.
2. Choose **Organization and publications** and **No-account sources**.
3. Open **Additional topics and search terms**. Optionally add **Events and narratives** or **Local document verification**. Local files are imported separately; selecting that topic does not upload or automatically search your files.
4. Optionally enter up to three terms separated by semicolons: `annual report; partnership; rapport annuel`. Wikipedia and Crossref use exactly these terms in addition to the original subject. Wikipedia editions can be `en,hi,es,fr`. This is not machine translation or a language filter on Crossref.
5. Open the research-plan preview. Review the exact queries, selected sources, question sequence and request budget. Adding topics does not run duplicate copies of a source. All queries share the same request budget.
6. Confirm authorization and run. Provider requests now leave the workstation. Watch the source activity table; inspect failures, no-match results and incomplete sources as well as successful results.
7. Review relevance before linking a result to the organization. A name match is a candidate, not proof of affiliation. Crossref contains deposited publications, GLEIF contains participating legal entities, and USAspending covers the documented US federal award types. None is the entire internet.

For a command preview without collecting anything, type on Home:

```text
Research example.org DNS, archived pages and compare documents using 30 requests
```

The plan retains the compatible infrastructure, website and document topics. Source permission and authorization still require review before execution. Requests remain limited to one explicit subject per command; saved case plans support multiple reviewed seeds.

## Trace a media file

On Home choose **Local archives and media**, then **Trace an exact media file**, and choose a file up to 25 MB. Running with the search checkbox clear only computes a local fingerprint. To look for source candidates, explicitly check **Search Wikimedia Commons** and run again. Only the SHA-1 search key is sent, without filename or file bytes.

This is an exact-hash index search, not perceptual reverse-image search. Changed files may not match; returned file bytes are not downloaded or independently verified. Upload dates do not establish capture time, original publication, location or ownership. Results are displayed for review and are not automatically attached to a case.

```powershell
.\.venv\Scripts\osint.exe media-source "C:\path\image.png"
.\.venv\Scripts\osint.exe media-source "C:\path\image.png" --search
```

Provider errors and requests are audited. Media-source CLI uses `--state` for an explicit audit workspace; otherwise it uses `.osint-state` in the working directory. Encrypted audit workspaces require their usual unlock configuration.

## Local assistant, archives and video

The existing [0.12 guide](release-v012.md) covers **Start Local Assistant.cmd**, the installed local model, local archive replay, scene-frame extraction and artifact-inclusive backup/restore. Model answers still require citation and semantic review. No cloud model is configured.

## Optional team testing

Desktop use needs no team server. For an existing test deployment, use its service token through the `OSINT_ACCEPTANCE_TOKEN` environment variable; do not paste tokens into chat or command arguments.

```powershell
.\.venv\Scripts\osint.exe deployment-check http://127.0.0.1:8765
.\.venv\Scripts\osint.exe deployment-load-check http://127.0.0.1:8765 --out http-results.json
```

The second command performs authentication/origin preflight checks and 60 paced reads across three clients, retains only status/timing metrics, follows no redirects, and respects existing server limits. It does not test production capacity, writes, real OIDC/MFA or PostgreSQL recovery. The [professional pilot](professional-pilot.md) covers those acceptance steps.

## Install the source package on another workstation

Extract `osint-framework-0.13.0-source.zip`. Install Python 3.11 or newer and run **Setup OSINT.cmd**, then **Start Personal Test.cmd**. Setup needs network access for dependencies. The ZIP excludes cases, credentials, virtual environments, downloaded model weights and native runtimes. Optional model/browser/FFmpeg/archive setup is documented in the 0.12 guide. The wheel is included separately for Python environments.

If results are empty, check the source activity and coverage preview first. Phone-only offline checks cannot discover subscribers or linked social accounts. If a later query fails, completed earlier queries now remain visible with an incomplete source status; do not treat that source as fully searched.
