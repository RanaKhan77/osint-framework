# Research desk and recovery — 0.11

This release implements further parts of the approved investigation-platform plan. The [original plan](approved-plan.txt) and [completion register](plan-status.md) are the durable project record. The full programme is still open.

## Start and try it

1. Close the old app and double-click **Launch OSINT.cmd**. The current local environment is updated to 0.11.
2. Choose **Explore an offline demonstration** on Home. It creates invented evidence without provider requests.
3. Enter `What does this case establish?` in the Home command bar and choose **Preview / ask**. The research desk displays cited observations and suggested review steps.
4. In **Notebook & review**, write a note or select a review type. Source annotations, contradictions, temporal claims and display groups need evidence IDs copied from Evidence. A contradiction needs two citations. Reversals reference the prior entry ID; original evidence is retained.
5. **Source catalogue** shows setup, limitations, alternatives and the last successful collection when recorded. Setup readiness is not a live-provider guarantee.
6. **Methods & next questions** previews English/Hindi/Spanish/French research vocabulary or prioritizes unresolved questions. Queries are not submitted automatically.
7. **Timeline & geography** displays analyst-entered event dates and organizational/document coordinates. It does not infer anyone's location or fetch external map tiles.
8. To start a new collection plan, enter `plan example.org | Which public records establish its web presence?` on Home. Review the generated form, purpose, scope and limits before running.

## Interrupted collection

In **Research**, select **Manual collection**, choose the query and sources, enter the purpose and confirm authorization. Select a case, then open **Jobs**, keep **Total runs = 1**, choose **Queue current form**, and process it. A job checkpoints completed source results, a bounded cache of uncredentialed public pages, preserved-artifact references and consumed HTTP requests. After a failure, cancellation or stale worker, select it and choose **Resume selected job**, then **Process one due job**.

Recovery retains the original scope and HTTP budget. It does not automatically restart crashed workers, recover schedules, or silently grant a new request allowance. At exhausted budget, create a new reviewed job. API responses using credentials are not persistently cached. Completed source observations keep their dates; a resumed extractor may parse older page bytes, whose capture dates are in report coverage. Original artifact files must remain available.

GET network/connect failures and HTTP 502/503/504 are retried once within the original request/time limits. Access denial, malformed data and provider cooldown responses are not automatically retried. Checkpoint cache is bounded to 64 entries / approximately 8 MB of bytes and retained with the case; encrypted workspaces encrypt checkpoint payloads.

## Local research commands

```powershell
.\.venv\Scripts\osint.exe assistant CASE_ID "What supports this claim?" --mode verify
.\.venv\Scripts\osint.exe next-questions CASE_ID
.\.venv\Scripts\osint.exe review-log CASE_ID
.\.venv\Scripts\osint.exe research-graph CASE_ID
.\.venv\Scripts\osint.exe source-catalogue --text archive
.\.venv\Scripts\osint.exe query-variants "Example organization" --languages en,hi
.\.venv\Scripts\osint.exe compare-documents before.pdf after.pdf
.\.venv\Scripts\osint.exe archive-review capture.wacz --out offline-review.html
.\.venv\Scripts\osint.exe redacted-assessment CASE_ID
.\.venv\Scripts\osint.exe geographic-context CASE_ID
.\.venv\Scripts\osint.exe media-frames local-video.mp4 new-frame-directory --seconds 0,5,10
```

All case commands accept `--state PATH`. Video sampling requires a separately installed FFmpeg; it was not available on this host. PDF/DOCX extraction uses the existing document extras. OCR requires Tesseract and the requested language data. `archive-review` validates WACZ 1.1 resource SHA-256/size declarations and generates inert text; it is not full browser replay or archive-signature verification. No capture scripts, remote assets or archive paths are executed/extracted.

`redacted-assessment` creates a structural summary with pseudonymous record/source labels. Identifiers, source URLs, excerpts, dates, original IDs and analyst narrative are omitted. Review the remaining counts before sharing. Regular assessment exports retain evidence and handling markings; they are plaintext.

## Optional local model

The default assistant is deterministic and needs no model or API key. It reports stored observations and review suggestions; it does not autonomously answer research questions.

For explicitly selected local inference, install and run Ollama yourself with a local model. Disable Ollama cloud features and verify the server's deployment settings; a loopback address alone cannot certify how a separately administered server processes data. No model is downloaded or started by this application.

```powershell
.\.venv\Scripts\osint.exe assistant CASE_ID "Which excerpt describes the publication?" --local-model YOUR_INSTALLED_MODEL
```

Only a bounded, eligible subset of the selected case's observations is sent to `127.0.0.1:11434`. Rejected/marked evidence is omitted. No shell, browsing, credential or case-query tools are exposed. Output is restricted to exact quotations with existing citations and an enumerated review suggestion. Broken citations, invented quotations and tool calls fail validation. Literal quotation validation does not establish relevance or truth. The local-model transport was fixture-tested; no actual model is configured here. Cloud inference and voice are not implemented.

## Team additions

The existing case permissions apply to `/cases/{id}/review-log` (GET/POST), `/cases/{id}/research-graph` (GET), `/cases/{id}/assistant` (GET, deterministic only), and `/jobs/{id}/resume` (POST). Writes require case write permission and preserve authenticated actor identity. Resume also rechecks the server source allowlist; workers recheck submitting-user access before collection.

## Implementation references

- [Webrecorder WACZ 1.1.1 specification](https://specs.webrecorder.net/wacz/1.1.1/) for resource hashes, manifests and archive layout. The local reader checks a bounded subset and does not implement active replay.
- [Ollama chat API](https://docs.ollama.com/api/chat) for explicitly selected local structured output.
- [GitHub repository API](https://docs.github.com/en/rest/repos/repos#get-a-repository) for the dated metadata review.

## Validation and remaining work

See [validation-v011.md](validation-v011.md), [plan-status.md](plan-status.md), and [professional-pilot.md](professional-pilot.md). Additional connectors, full archive replay, automatic multilingual execution, advanced model reasoning and real deployment acceptance remain unfinished. This release is not an agency-readiness claim.
