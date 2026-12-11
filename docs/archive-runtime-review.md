# Isolated archive runtime review — 27 September 2026

The export bridge uses Webrecorder `wacz==0.6.0` in `.tools/wacz`. It receives a WARC generated from digest-verified framework artifacts. The child receives a minimal environment, has a 90-second limit, and Python socket operations are denied. This is application-level containment, not OS-level isolation. Output is inspected before publication, and existing output files are never overwritten.

The initial separate dependency scan found advisories affecting IDNA 2.10 and pip 25.0.1. Upstream CDXJ Indexer 1.4.6 declares an obsolete temporary `idna<3.0` compatibility pin. The reviewed setup now installs pip 26.2.1 and IDNA 3.19 with a **locally rebuilt CDXJ wheel**, not an unmodified upstream release.

`scripts/build_archive_dependency.py` verifies the official wheel SHA-256 `91ff88e0ca8f39f9e772ccfb6e3d245344b8e80db04cca5e88f184f8cbbd6604`, changes only `Requires-Dist: idna<3.0` to `Requires-Dist: idna>=3.15,<4`, and regenerates RECORD. Python source and bundled license files remain byte-identical. The original and modified wheel digests are recorded in `.tools/archive-wheel/patch-manifest.json`. Tests assert that only METADATA and RECORD change. Any different upstream bytes fail closed.

The local patch must be maintained or retired when upstream resolves the dependency constraint. The tool remains a separate process and environment. Its upstream Apache-2.0 license and transitive dependency licenses apply separately from this framework's MIT license; the framework source ZIP does not bundle downloaded third-party runtimes. The root-file review of shortlisted projects is not a full transitive licensing audit.

The repaired environment passes `pip check` and the 27 September 2026 advisory scan reports no known vulnerabilities. This statement describes the scanned Python packages at that time; it is not a code audit, a browser/FFmpeg vulnerability assessment, or proof that no vulnerabilities exist. Native WACZ export/integrity/text round-trip and local browser replay are validated separately.

References: [CDXJ dependency declarations](https://github.com/webrecorder/cdxj-indexer/blob/main/setup.py), [Webrecorder packager](https://github.com/webrecorder/py-wacz), [IDNA releases](https://pypi.org/project/idna/).
