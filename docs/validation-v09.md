# v0.9 validation record

Local Windows / Python 3.12.14 checks, 19–20 September 2026.

- Full source suite: **396 passed, one browser-access failure, one PostgreSQL skip**. The browser failure was a Windows sandbox denial reading the already installed Chromium executable. The identical synthetic browser test then passed with access to that executable. Combined result: **397 passing tests; PostgreSQL remains untested**.
- The new case-plan/brief/desktop tests were rerun after improving the readable plan preview: **36 passed**. The new backup suite passed all four checks, including encrypted restore, integrity/tamper checks, hold preservation and pending-job cancellation.
- Ruff, credential-pattern scanning and `pip check` passed.
- `pip-audit --local` reported **no known vulnerabilities** in the installed dependency set; `dist/sbom-v0.9.cdx.json` records that scan. This is a point-in-time dependency check, not an independent application security assessment.
- Installed non-editable v0.9 wheel checks exercised CLI commands, local phone processing, case plans, idempotent queueing, briefs, holds, SQLite backup/restore, encryption, signed evidence, MISP/STIX, Scrapy, local extraction, document evidence and an authenticated loopback API. The temporary API process was stopped after the check.
- Desktop rendering and interaction checks covered the new Case plan tab. A synthetic profile file imported three cited claims through the installed package with no provider requests.
- The packaged labelled import benchmark passed **11 synthetic cases**, with 10 expected entities, zero false positives and zero false negatives. This measures those import fixtures only; it does not establish real-world identity accuracy or whole-web recall.

Test state and evidence were written under `.release-check` or temporary test directories. Existing user cases and reports were not deleted or converted. New database tables are additive.

Release artifacts include a wheel, source distribution, source ZIP, SBOM and SHA-256 checksums. The artifact verifier checks packaged Python/JSON against the source and installed package, and rejects private state, credentials, evidence exports and test workspaces in the source archive.

Still unverified here: actual PostgreSQL, external OIDC/MFA and OpenCTI deployments, recovery of separately stored page/report files, provider accounts not supplied by the user, sustained production load, cross-platform execution, representative labelled person-resolution data and independent security review. There is no promise of complete social-platform coverage or subscriber identification.
