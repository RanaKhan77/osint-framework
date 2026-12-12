# Roadmap

This roadmap describes direction, not a commitment to dates. Priorities can change
when a safety, evidence-integrity, or maintenance issue is more urgent.

## Status key

- **Shipped** — available in the current release line.
- **Next** — near-term work with a clear scope.
- **Exploring** — under consideration; design or validation is still needed.
- **Not planned** — outside the project's scope and safety boundary.

## Shipped

- Local collection, exact correlation, HTML/JSON/GraphML reports, and a synthetic
  offline demo.
- Policy acceptance, purpose/authorization gating, hash-chained audit, pacing, and
  source health.
- Desktop workbench, cases, document evidence, scoped page collection, imports and
  STIX/MISP/OpenCTI exchange.
- Optional loopback team API with roles and case access.
- GitHub Pages documentation, issue templates, contribution guidance, citation
  metadata, and the 0.14.1 documentation/release preparation.

## Next

- Publish the package to PyPI through the trusted-publishing workflow and verify a
  clean install from the published artifact.
- Add a Linux desktop smoke test to CI, alongside the existing Windows desktop job.
- Add `osint --version` and a test that the CLI version matches the package version.
- Document `osint export-schema` and add a test that the exported schema matches the
  Pydantic models.
- Add an `examples/README.md` that maps each fixture to its import command.
- Add a minimal plugin template under `examples/plugins/` with a test.
- Add a troubleshooting guide for common setup, missing-key, and source-health
  failures.
- Add a documentation link-checking CI job.
- Continue adapter compatibility tests and clearer source-health diagnostics.

## Exploring

- Remote team deployment guidance with TLS, SSO/MFA, and explicit retention and
  backup requirements.
- Packaging and validation on additional operating systems.
- Version pinning and compatibility tests for optional upstream binaries and
  provider APIs.
- More versioned import and export adapters, each with fixtures and explicit
  failure behavior.
- Independent security review and sustained load/acceptance testing for a
  production deployment.
- Better visual summaries of source coverage and evidence gaps without implying
  that missing data proves absence.

## Not planned

- Whole-internet search or a claim to cover every public source.
- Identity verification, face matching, or automatic person merging.
- Raw breach-data distribution, authentication bypass, CAPTCHA evasion, or private
  profile access.
- A hosted personal-data database or a public multi-tenant service in this
  repository.
- Offensive or unauthorized collection.

## How priorities are chosen

Changes should preserve the core invariants: evidence provenance, exact
correlation, explicit authorization, bounded collection, and reproducible outputs.
A feature that weakens those invariants is unlikely to be accepted even if it adds
coverage.

## How to influence the roadmap

Open or comment on a GitHub issue with the real use case, the current behavior, and
what a safe outcome would look like. Reproducible reports are more useful than
broad requests. Security reports should follow [SECURITY.md](https://github.com/nimeshupadhyay12/osint-framework/blob/main/SECURITY.md),
not a public issue.

For the technical deployment boundary, see the
[project specification](project-spec.md) and [architecture](architecture.md).
