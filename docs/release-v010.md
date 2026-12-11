# Research workspace 0.10

This is a working incremental release of the approved programme, not an agency
certification or a claim that all 50 upstream applications are embedded.

## Start here

1. Close any older OSINT window, then double-click **Launch OSINT.cmd**.
2. On **Home**, choose **Explore an offline demonstration**. It uses invented data
   and makes no provider requests. Select an evidence row to see its source and context.
3. Choose **Home → Start guided research**. Enter a question and a subject such as
   `example.org`. Choose Organization and publications or Public-source overview.
4. Keep **No-account sources** selected if you have no provider accounts. Enter a
   meaningful purpose. Open **Show research questions and coverage gaps** before running.
5. For a real query, confirm its authorization and choose **Run investigation**.
   Public API/index requests may occur; a source being ready does not guarantee access.
6. Watch source activity below the workspace. **Stop collection** cancels pending
   work; completed source results are retained. Cancellation can discard unfinished
   findings from a still-running source. Preserved page artifacts remain separate.
7. Review **Evidence**, then **Reports**. Write an assessment, select supporting
   evidence in Evidence, return to Reports and choose **Cite selected evidence**.
   Add counterevidence when relevant. Save a revision; prior revisions are retained.
8. Export the assessment as Markdown or JSON. Explicit exports are plaintext,
   including from encrypted workspaces; the save dialog makes this visible.

For a phone demonstration use `+12025550123` (fictional example). Without online
provider access or supplied permitted pages, expect offline format/numbering metadata
only. The preview and result summary explicitly say that no web discovery took place.

## Changes

- Home and sidebar navigation; guided questions and six deterministic playbooks.
- Coverage preview with source access requirements, unsupported steps and stop conditions.
- Advanced source/page/budget controls collapse in guided mode.
- Live queued/running/completed/empty/failed/cancelled source activity and a visible Stop button.
- One page extractor selected per guided run to avoid duplicate collection.
- Public page/robots cache limited to a single HTTP client/run, 64 entries and 8 MB.
  Concurrent identical requests are coalesced; API credentials are never cached.
- New `sitemap` source: one permitted host's `/sitemap.xml`, robots checked, shared
  request budget, no recursive sitemap or page fetch. Listed URLs remain unverified leads.
- New `xurlfind3r` and `xsubfind3r` offline import contracts, bringing the catalogue
  to **38 source modules** and **22 import formats**.
- Cited analyst assessments, counterevidence, revision history, observation timelines,
  possible copied-content overlap and warnings when a cited finding is later rejected.
- Optional team API assessment endpoints reuse case permissions and actor identities.
- Searchable repository coverage includes all 50 shortlisted projects with honest status.

The question planner and assessment generator are deterministic. They do not use a
language model, translate searches, autonomously resolve questions, or run extra research
on the user's account. Questions requiring document review are labelled as such.

## CLI

```powershell
.\.venv\Scripts\osint.exe plan example.org --playbook organization
.\.venv\Scripts\osint.exe plan +12025550123 --type phone --json
.\.venv\Scripts\osint.exe research example.org --profile quick --playbook infrastructure --question "What do the available public records establish?" --purpose "Authorized organization review" --authorized
.\.venv\Scripts\osint.exe assessment CASE_ID
```

`plan` makes no provider calls. `research` does. The existing policy initialization,
case selection and state-directory options continue to apply.

## Import contracts

Select **Research → Import a tool export**, set a domain query, and choose:

- `xurlfind3r`: one plain HTTP(S) URL per line, from silent non-JSON output.
- `xsubfind3r`: one plain hostname per line, from silent non-JSON output.

Synthetic examples are in `examples/xurlfind3r.txt` and `examples/xsubfind3r.txt`.
Duplicates are removed; unrelated domains are omitted; malformed formats fail atomically.
Original provider and collection dates cannot be recovered from plain lines. These
imports retain file hashes and label receipt time. No upstream executable is installed.

Contracts checked against the upstream README output descriptions on 22 September 2026:
https://github.com/hueristiq/xurlfind3r and https://github.com/hueristiq/xsubfind3r.
Their JSONL formats are not supported by these adapters.

## Team API

- `GET /cases/{case_id}/assessment`: current cited case review.
- `GET /cases/{case_id}/assessment-history`: immutable analyst revision records.
- `POST /cases/{case_id}/assessment`: record a question, assessment, status, supporting
  evidence IDs and counterevidence IDs. Requires write access to that case.

Supported statuses: `open`, `supported`, `mixed`, `not_supported`. These are analyst
judgements. Closing a question requires appropriate case-local citations; rejected
evidence cannot be newly cited. Subsequent rejection flags earlier assessments for review.

## Remaining programme work

- Native execution and live-provider validation of additional shortlisted tools.
- Persistent page-level crawler checkpoints and automatic retry policy beyond existing
  durable jobs/manual failed-source reruns. The new cache is in-memory only.
- WACZ replay, media keyframes, interactive geography and multilingual query execution.
- Optional local/cloud language-model assistant and voice control.
- Calibrated, representative real-world precision/recall evaluation and usability trials.
- External PostgreSQL/IdP deployments, load testing and independent security review.

Existing signed evidence bundles, WARC export, case backup, encryption, jobs, reviewed
follow-ups, media inspection and team controls are retained. These are not replacements
for the unresolved items above. See `implementation-programme.md` for the programme order.
