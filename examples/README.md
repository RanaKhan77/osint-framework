# Example files

Every file in this folder is synthetic: the people, organizations and results are invented, and the domains, IP addresses and phone numbers are reserved for documentation. Every command below reads local files only and makes no network request.

Run the commands from the repository root. The first time, read and accept the policy with `osint init`. Each import writes its reports to a new folder in `reports/`, and the synthetic queries are recorded in the local audit log. In PowerShell, Command Prompt and Unix shells the commands are the same.

## Tool exports

`osint import-results` turns an export into findings. `--tool` names the export format.

| File | Format | Command | Details |
|---|---|---|---|
| [amass-names.txt](amass-names.txt) | Amass v5 names, one per line | `osint import-results examples/amass-names.txt --tool amass --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.3 integrations](../docs/integrations-v03.md) |
| [extraction/crawl4ai.json](extraction/crawl4ai.json) | Crawl4AI result | `osint import-results examples/extraction/crawl4ai.json --tool crawl4ai --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.8 release](../docs/release-v08.md) |
| [extraction/firecrawl.json](extraction/firecrawl.json) | Firecrawl scrape response | `osint import-results examples/extraction/firecrawl.json --tool firecrawl --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.8 release](../docs/release-v08.md) |
| [photon-export.json](photon-export.json) | Photon `exported.json` | `osint import-results examples/photon-export.json --tool photon --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.4 contracts](../docs/free-and-team-v04.md#community-tool-imports) |
| [public-profile.json](public-profile.json) | `public-profile-v1` profile export | `osint import-results examples/public-profile.json --tool public_profile --query https://example.org/profiles/demo --type url --purpose "Synthetic example import" --authorized` | [v0.9 release](../docs/release-v09.md) |
| [recon-ng-hosts.csv](recon-ng-hosts.csv) | Recon-ng hosts CSV | `osint import-results examples/recon-ng-hosts.csv --tool recon_ng --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.4 contracts](../docs/free-and-team-v04.md#community-tool-imports) |
| [scrapy-public-pages.jsonl](scrapy-public-pages.jsonl) | Scrapy items, JSON Lines | `osint import-results examples/scrapy-public-pages.jsonl --tool scrapy --query +12025550123 --type phone --purpose "Synthetic example import" --authorized` | [Scrapy feed](../docs/scrapy-feed.md) |
| [sherlock.csv](sherlock.csv) | Sherlock CSV | `osint import-results examples/sherlock.csv --tool sherlock --query demo_user --type username --purpose "Synthetic example import" --authorized` | [Main README](../README.md#github-tool-interoperability) |
| [spiderfoot.json](spiderfoot.json) | SpiderFoot JSON event array | `osint import-results examples/spiderfoot.json --tool spiderfoot --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.3 integrations](../docs/integrations-v03.md) |
| [subfinder.jsonl](subfinder.jsonl) | Subfinder JSON Lines | `osint import-results examples/subfinder.jsonl --tool subfinder --query example.org --type domain --purpose "Synthetic example import" --authorized` | [Main README](../README.md#github-tool-interoperability) |
| [theharvester.jsonl](theharvester.jsonl) | theHarvester v5 JSON Lines | `osint import-results examples/theharvester.jsonl --tool theharvester --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.3 integrations](../docs/integrations-v03.md) |
| [whatsmyname-registry.json](whatsmyname-registry.json) | WhatsMyName `wmn-data.json` | `osint import-results examples/whatsmyname-registry.json --tool whatsmyname --query demo_user --type username --purpose "Synthetic example import" --authorized` | [v0.4 contracts](../docs/free-and-team-v04.md#community-tool-imports) |
| [xsubfind3r.txt](xsubfind3r.txt) | xsubfind3r names, one per line | `osint import-results examples/xsubfind3r.txt --tool xsubfind3r --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.10 release](../docs/release-v010.md) |
| [xurlfind3r.txt](xurlfind3r.txt) | xurlfind3r URLs, one per line | `osint import-results examples/xurlfind3r.txt --tool xurlfind3r --query example.org --type domain --purpose "Synthetic example import" --authorized` | [v0.10 release](../docs/release-v010.md) |

## Documents, pages and plans

| File | What it is | Command | Details |
|---|---|---|---|
| [case-plan.json](case-plan.json) | A plan for several identifiers in one case | `osint case-plan preview examples/case-plan.json` | [v0.9 release](../docs/release-v09.md) |
| [document.txt](document.txt) | A text document that mentions a domain, an email and a phone number | `osint document examples/document.txt example.org --type domain --purpose "Synthetic example document" --authorized` | [Main README](../README.md#cases-and-local-documents) |
| [public-contact.html](public-contact.html) | A contact page. The phone tests also use it. | `osint document examples/public-contact.html +12025550123 --type phone --purpose "Synthetic example document" --authorized` | [Main README](../README.md#cases-and-local-documents) |
| [extraction/original.html](extraction/original.html) | A saved article page | `osint extract-page examples/extraction/original.html --url https://example.org/ --out reports/original-page.json` | [v0.8 release](../docs/release-v08.md) |
| [extraction/changed.html](extraction/changed.html) | The same page after a layout change. `original.html` is its reference. | `osint extract-page examples/extraction/changed.html --url https://example.org/ --engine scrapling --css ".contact-card" --reference examples/extraction/original.html --out reports/changed-page.json` | [v0.8 release](../docs/release-v08.md) |

The last command needs the optional extraction packages: `python -m pip install ".[extraction]"`. In `extract-page`, `--url` only labels the capture. The page is not fetched.
