# v0.9: cases with multiple identifiers, public imports and recovery

No API accounts are required for the new workflow. It selects available no-key sources, records gaps and imports files you already have. Provider availability still affects live results. Local phone metadata does not reveal a subscriber or current location. A profile import does not independently verify a platform account.

## Desktop steps

1. Close an older instance, then double-click **Launch OSINT.cmd**. The heading should say **VERSION 0.9**.
2. Create or select a case. Open **Case plan**.
3. Enter one seed per line, optionally prefixed with its type. Example:

   ```text
   phone:+12025550123
   email:hello@example.org
   url:https://example.org/profiles/demo
   ```

4. Enter a purpose of at least eight characters, confirm authorization and choose the **total** request budget. Up to ten distinct normalized identifiers and 200 requests are supported. The allocation is divided across seeds; unused requests are not moved to another seed.
5. Select **Preview coverage**. This sends no provider requests. Each entry lists selected sources and why others were excluded. `local_import_needed` means no collection source is ready. An available archive/index source does not mean the underlying social platform is accessible.
6. Select **Save draft plan**, review its saved details, then **Queue selected saved plan**. Requeueing the same saved plan does not duplicate work. If source readiness or the server allowlist changes, create a new draft.
7. Open **Jobs and schedules → Process one due job**, once for each due job, or use the continuous worker below. Cancel jobs from that tab when needed.
8. For a local profile export, open **Investigate**, choose type **url**, enter the exact profile URL, choose **Import a tool export → public_profile**, and browse to the file. Use the same case. The synthetic file `examples/public-profile.json` imports three invented claims without any network request.
9. Open **Case evidence and graph → Identity brief**. Review original claims before accepting or rejecting them. Shared names and handles never establish shared identity. Imported self-reported contacts remain tentative.

The example identifiers are synthetic. `hello@example.org` and the profile URL are demonstration values, not functioning accounts. Use the local profile import for a fully offline test. A queued plan can contact public providers.

## CLI

Run from the project folder in PowerShell. Substitute your case ID for `CASE_ID` and the returned plan ID for `PLAN_ID`.

```powershell
.\.venv\Scripts\osint.exe init --accept-policy
.\.venv\Scripts\osint.exe cases create "Example investigation"
.\.venv\Scripts\osint.exe case-plan preview examples/case-plan.json
.\.venv\Scripts\osint.exe case-plan create CASE_ID examples/case-plan.json
.\.venv\Scripts\osint.exe case-plan queue CASE_ID PLAN_ID
.\.venv\Scripts\osint.exe jobs worker --once
.\.venv\Scripts\osint.exe identity-brief CASE_ID --format markdown --out evidence-brief.md
.\.venv\Scripts\osint.exe identity-brief CASE_ID --format json --accepted-only --out reviewed-brief.json
```

Run `jobs worker --help` for the continuous worker option. Commands accept `--state` for another workspace. Brief exports are **plaintext**, including from an encrypted workspace; choose an appropriate destination. Maximum brief sections contain 2,000 entities, 20 saved query seeds and paths of at most three claims. Per-entity and per-step citation truncation is explicit. Evidence dictionaries retain original claim direction, URL, timestamp, review, originating runs and import hash. Exact profile URL matching is labeled separately from exact typed-entity matching.

## Public profile import contract

`public-profile-v1` is a framework interchange format for an analyst's public observations or a subject-provided export. It does not pretend to parse arbitrary native LinkedIn, Instagram or Facebook downloads. Translate approved data into this documented format first.

The query must exactly match `profile_url`. Required fields are `schema_version`, `profile_url`, `source_url`, timezone-aware `observed_at`, `collection_basis`, `visibility` (`public` or `subject_provided`) and `claims`. Each claim has `type`, `value` and an exact supporting `excerpt`. Supported claim types are name, username, organization, email, phone, profile and URL. Unknown fields are rejected; timestamps cannot be blank or in the future. Claims and excerpts remain user-supplied, not independently verified. Imports retain the input file hash and receipt time.

At most 30 claims per record are accepted, subject to the existing 10 MB file, 8 MB expanded output and `max_findings` limits. The importer never fetches URLs or executes content. Platform access, collection permission and original export authenticity remain external facts to verify.

## Local image review

```powershell
.\.venv\Scripts\osint.exe inspect-media .\image.png
.\.venv\Scripts\osint.exe inspect-media .\image.png --compare .\other.png
```

Requires the documents extra (installed in this workspace). Reports dimensions, format, SHA-256, selected EXIF camera/software fields and a 64-bit difference hash. Exact duplicates use SHA-256; perceptual hash distance is only a review aid. Metadata can be edited. Images are bounded to 10 MB and 20 million pixels; animated images require choosing a still frame. GPS, camera serial and owner metadata are omitted. There is no face recognition, reverse-image provider call, audio transcription or video investigation module.

## Holds, retention and recovery

```powershell
.\.venv\Scripts\osint.exe case-hold CASE_ID --reason "Preserve evidence pending case review"
.\.venv\Scripts\osint.exe retention-plan --days 90
.\.venv\Scripts\osint.exe case-hold CASE_ID --release --reason "Approved closure and retention review"
```

A hold blocks database case deletion. Retention considers the most recent report, note, review or hold change. Exported reports and backups require their own retention handling. Local filesystem/database administrators remain trusted; this is not a storage-level immutable hold.

Stop desktop/API/worker processes before recovery operations. For SQLite state:

```powershell
.\.venv\Scripts\osint.exe workspace-backup create .\backups\case-state-001
.\.venv\Scripts\osint.exe workspace-backup verify .\backups\case-state-001
.\.venv\Scripts\osint.exe workspace-backup restore .\backups\case-state-001 .\restored-state
```

Backup takes database write locks, uses SQLite snapshots and verifies hashes and database integrity. The destination must be new, outside the workspace. **Only workspace SQLite databases and `vault.json` are included**, up to 500 MB. Separately back up `reports`, page evidence, original imports, keychain secrets and signing keys as appropriate. Report artifact paths are not rewritten. PostgreSQL requires its own database recovery procedure.

Restore verifies each file before copying into a new directory and cancels queued/running jobs to prevent replay. Saved queued plans remain historical; create a new plan after reviewing restored evidence. An encrypted restore requires the original passphrase. A failed restore may leave an incomplete directory for inspection; do not use it. Checksums detect corruption, not an attacker replacing both files and manifest; `evidence sign-file` can sign the manifest separately.

## Team API additions

- `POST /cases/{case_id}/plans`: create a draft using `case-plan-v1` request fields.
- `GET /cases/{case_id}/plans`: inspect saved plans.
- `POST /cases/{case_id}/plans/{plan_id}/queue`: atomic queue submission, respecting the server source allowlist.
- `GET /cases/{case_id}/identity-brief?accepted_only=true`: derived brief with case access checks.
- `POST /cases/{case_id}/hold`: administrator-only hold/release using `active` and `reason`.

Analysts need case write access to create/queue plans. Viewers may read assigned cases but cannot queue or alter holds. Workers retain submitter identity and recheck case access before collection. Existing bearer/OIDC, rate-limit, request-size and source policies still apply.

## Scope of this release

See [requirements coverage](requirements-v09.md) and [validation](validation-v09.md). Public/API coverage is finite. No module can promise all personal details, access to private social content, or a complete internet search. This release does not claim independent security certification or production validation against your infrastructure.
