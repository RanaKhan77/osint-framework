# Frequently asked questions

## Is this a people-search engine?

No. The framework collects public or authorized evidence for a typed identifier
(username, email, phone, domain, IP, URL, or name), normalizes it, and builds an
exact relationship graph. It does not claim to identify a person, verify identity,
or find every account that exists.

## Does it scrape the whole internet?

No. Collection is bounded. Some adapters use public APIs or provider keys. Page
collection requires exact host scope, a permission reference, and reviewed robots
rules. The engine has per-source deadlines, a request budget, pacing, and result
limits. Missing evidence is not evidence of absence.

## Can I use it without API keys?

Yes. `osint demo` is fully offline and synthetic. Several adapters work without a
key, including GitHub, Bluesky, DNS, crt.sh, RDAP, offline phone numbering
metadata, and the free-source adapters. Provider-key adapters such as HIBP, Hunter,
VirusTotal, Shodan, Twilio, and Brave are opt-in. `osint doctor` shows what is
installed and configured; it does not verify provider access.

## What does `--authorized` mean?

It is an explicit operator statement that the query is within the scope you are
allowed to investigate. The tool cannot verify your legal basis or consent.
Research commands also require a purpose and first-launch policy acceptance. Use
`osint init` to read and accept the policy; `osint init --accept-policy` is the
deliberate noninteractive form.

## Where is my data stored?

By default, state is under `.osint-state/` and reports are under `reports/`. The
offline demo writes to `demo-report/synthetic-demo/`. Reports, cases, and backups
stay local and can contain personal data. Use `--state PATH` when several
invocations should share audit and pacing limits.

## Why did a source return `empty` instead of `error`?

`empty` means the source completed but returned no matching observation within the
selected scope. `error` means collection failed. `skipped` means the source could
not run, for example because a key is missing or the input type is unsupported.
Review the module message and `osint doctor`; do not convert `empty` or `error`
into a claim that no evidence exists.

## Does correlation merge people automatically?

No. Correlation links exact typed identifiers and deduplicates evidence. Display
groups are reversible and labeled. The framework does not perform face matching,
implicit person merging, bulk-person enumeration, or automatic pivoting.

## Can I add a source or an import format?

Yes. Source plugins use the `osint_framework.modules` entry-point group. Plugins
execute installed Python code, so they are opt-in and require explicit approval.
They cannot replace a built-in module. Import and exchange formats live under
`integrations/` and need explicit parsing, limits, provenance, and tests. See
[Architecture](architecture.md) and the plugin documentation.

## Does the desktop work on Linux and macOS?

The CLI is cross-platform. The desktop uses PySide6 and should run where its
dependencies are available, but the packaged desktop smoke test currently runs on
Windows CI. Linux desktop validation is tracked as a contribution opportunity.
Tesseract OCR is optional and must be installed separately.

## Is this ready for a multi-user production deployment?

The team API is optional and loopback-oriented. It supports local roles, tokens,
case access, and OIDC bindings, but remote TLS, SSO/MFA, distributed workers,
retention policy, and independent security review remain deployment work. See the
[project specification](project-spec.md) and the [roadmap](roadmap.md).

## How do I report a security issue?

Use the private GitHub Security Advisory link in [SECURITY.md](https://github.com/nimeshupadhyay12/osint-framework/blob/main/SECURITY.md).
Do not open a public issue for a suspected vulnerability, leaked credential, or a
report that contains personal data. A public issue is fine for non-sensitive setup
questions and documentation fixes.

## How can I contribute?

Read [CONTRIBUTING.md](https://github.com/nimeshupadhyay12/osint-framework/blob/main/CONTRIBUTING.md)
and the [code of conduct](https://github.com/nimeshupadhyay12/osint-framework/blob/main/CODE_OF_CONDUCT.md).
Useful contributions include reproducible bug reports, documentation fixes, adapter
tests, and focused code changes that preserve the evidence and authorization
boundaries. Do not use the project for unauthorized collection or offensive
activity.
