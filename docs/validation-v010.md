# v0.10 validation record

Local Windows checks, 23 September 2026.

- Full regression suite: **420 passed, 2 skipped**, 14 warnings. Skips: optional real Chromium execution was not enabled; no PostgreSQL integration server was configured.
- After final import-provenance and sitemap-digest metadata changes: **63 targeted tests passed**, 2 warnings.
- Ruff, the repository's credential-pattern check and `pip check` passed. The credential check is a small pattern scanner, not an independent security review.
- Built and installed the non-editable **0.10.0** wheel into the existing project environment without downloading dependencies.
- Installed-package smoke checks passed for offline CLI planning, the 50-project catalogue, case assessments, local phone metadata, synthetic reports, audit verification, case plans, queue idempotency and SQLite backup/restore.
- Desktop rendering, Scrapling/Trafilatura local extraction, Scrapy, STIX/MISP, document imports, encrypted queued jobs, signed bundles, retention and an authenticated loopback API/search passed. The temporary API process was stopped.
- Generated and inspected synthetic research-workspace screenshots, including the rendered assessment view. No live target investigation was performed.

Existing user cases and reports were preserved. Release tests used `.release-check/v010-final` and temporary workspaces. New assessment tables are additive.

The release includes a wheel, source distribution, source ZIP and SHA-256 checksums. The artifact verifier checks Python/JSON consistency across source, wheel and installed package, archive integrity and exclusion of private state. No new dependency vulnerability scan or SBOM was generated for this release; the prior release's scan is not presented as a fresh result.

This validates local implementation behavior. It does not establish live-provider coverage, representative research precision/recall, production load capacity or agency readiness. Additional native integrations, persistent crawler checkpoints, WACZ replay, multilingual execution, optional AI assistance and external deployment validation remain documented in [the release guide](release-v010.md).
