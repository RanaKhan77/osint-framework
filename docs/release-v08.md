# v0.8 — extraction and repository interoperability

This release has 37 collection modules and 19 offline import formats. It adds working subsets of the researched tools. It does **not** embed every feature of those projects or search the entire internet. The complete, explicit coverage map is available with `osint repository-coverage` and in the desktop's **Sources and credentials → Repository coverage** dialog.

The same map is available as a [45-repository comparison table](repository-coverage-v08.md).

## Start on this computer

1. Close and reopen the framework with `Launch OSINT.cmd` in the project folder. The local environment has the new parsers installed.
2. Choose **URL** or **domain** in **Investigate**, enter the target and a meaningful purpose, and choose manual source selection.
3. Select `scrapling_pages` for page/link extraction, `trafilatura_pages` for main article text and Markdown, `structured_pages` for JSON-LD/Open Graph claims, or `playwright_pages` for bounded JavaScript rendering. Selecting multiple page collectors currently fetches pages separately and consumes the shared request budget; choose the extractor you need.
4. Enter the exact permitted hostname in **Page scope**, a reviewed collection reference in **Permission**, and a small page limit. Confirm authorization and run.
5. Inspect findings in the case evidence view. `page_observed` metadata contains extracted text and its limits. Trafilatura also provides Markdown. `publishes_structured_claim` means the page publishes a statement, not that the statement is independently verified.
6. To import an existing crawler export, choose the offline import mode, select `firecrawl`, `crawl4ai`, or `page_capture`, and choose the file. Use a domain query or the exact captured URL. The import makes no network requests.

On a fresh installation run `Setup OSINT.cmd`, which now includes the `extraction` and `browser` extras and Chromium. For CLI-only installations:

```powershell
.venv\Scripts\python.exe -m pip install ".[extraction]"
.venv\Scripts\osint.exe doctor --json
```

No API keys or LLM subscriptions are required for the new collectors. The three HTML parsers work without a browser. `playwright_pages` additionally requires Playwright and Chromium, both installed on this computer. The framework does not bypass challenges or authenticate to sites.

## JavaScript rendering

Select `playwright_pages` explicitly in manual collection mode. Guided research and automatic source-selection buttons exclude browser execution. On other installations, install it with:

```powershell
.venv\Scripts\python.exe -m pip install ".[browser]"
.venv\Scripts\python.exe -m playwright install chromium
```

The collector loads the scoped seed HTML into a fresh Chromium context. Same-origin GET script, stylesheet and fetch/XHR resources are fulfilled by the framework's pinned HTTP client and charged to the shared request budget. Resource URLs remain subject to robots rules and the page policy; query strings and private paths are excluded. All other request types, cross-origin resources, further navigation, service workers, WebSockets, forms and downloads are blocked. No source cookies or authorization headers are copied to browser requests. An additional dead proxy closes the browser's normal fallback network path.

Rendering is limited to 90 seconds per page and initial scripts plus a short settling interval. It does not click, log in, solve challenges, scroll indefinitely, or wait for every possible delayed request. Blocking external assets can leave a page incomplete. Findings include resource failure/block counts, the original HTML digest, a rendered DOM digest, and extracted rendered text. Optional page preservation stores the fetched HTML and eligible HTML resources, not the complete rendered DOM. The renderer applies its own Content Security Policy and does not reproduce every original response header; this is a constrained collection view, not a pixel-identical browser replay.

Setup inventory checks whether the Playwright library is present; Chromium availability is checked when the collector runs. Team servers exclude this source by default; administrators must explicitly allow it to make it available to team jobs.

## Offline adaptive extraction demo

Run these commands from the project directory. These fictional fixtures perform no internet lookup:

```powershell
.venv\Scripts\osint.exe extract-page examples\extraction\changed.html --url https://example.org/ --engine scrapling --css ".contact-card" --reference examples\extraction\original.html --out demo-report\adaptive-capture.json
.venv\Scripts\osint.exe extract-page examples\extraction\original.html --url https://example.org/ --engine trafilatura --out demo-report\article-capture.json
```

The first output reports `selection_mode: adaptive_review_required` and includes both input hashes. The old CSS selector no longer exists, so Scrapling proposes a similar element. Inspect `selected` before relying on it. XPath is available with `--xpath` instead of `--css`. Reference HTML must match exactly one element. A failed match is recorded as `no_match`; there is no claim that adaptive recovery always works. This operation stores no implicit Scrapling selector database.

`extract-page` is a local transformation. Its supplied URL is a label, not evidence that the framework visited that URL. Its JSON can be imported as `page_capture`; imports remain tentative. Selected adaptive fields are for local review and are not automatically turned into person or organization facts.

## Import contracts

All files are UTF-8, capped at 10 MB. Imports reject mismatched scope, malformed values, unsuccessful vendor results, reported non-200 pages, and conflicting contents for one URL in the same import. Default finding limits still apply. URL queries require exact URL equality; domain queries permit that domain and its subdomains with an exact suffix boundary. No links or JSON-LD contexts are fetched during import.

**Firecrawl:** accepts a scrape response `{ "success": true, "data": {...} }`, crawl `data` arrays, or document objects. Each document needs `metadata.sourceURL` and `markdown`, `html`, or `rawHtml`. An optional `metadata.statusCode` must be 200. Pagination is not fetched; completeness of the upstream crawl remains unknown. Example: `examples/extraction/firecrawl.json`.

**Crawl4AI:** accepts exported successful `CrawlResult` objects, arrays or JSONL, with `url`, `success: true`, and `markdown.raw_markdown`, string `markdown`, or HTML. Optional `status_code` must be 200. LLM-generated `extracted_content` is not interpreted as identity evidence. Example: `examples/extraction/crawl4ai.json`.

**Capture bridge:** an explicit interchange format, not a parser for arbitrary exports from every tool:

```json
{
  "schema": "page-capture-v1",
  "tool": "playwright",
  "url": "https://example.org/",
  "title": "Example",
  "text": "Captured page text from your reviewed collection.",
  "observed_at": "2026-09-18T00:00:00Z"
}
```

Supported tool labels: `scrapling`, `trafilatura`, `structured`, `crawlee`, `scrapy`, `playwright`, `puppeteer`, `selenium`, `stagehand`, `browser-use`, `scrapegraph-ai`, `colly`, `rod`, `mechanicalsoup`, `helium`. Labels are user-supplied provenance, not verification that a tool ran. Provide `html` instead of text if needed. Limit: 100,000 text characters, 1 MB HTML, 1,000 title characters per page. Findings retain up to 24,000 characters, a content digest, import-file digest, and an explicit truncation flag. Missing observation time remains an import receipt time, never a fabricated source time.

In an existing authorized Playwright script, create the contract after collecting the page:

```python
# `page` is your already loaded Playwright Page; this example does not launch or navigate it.
capture = {
    "schema": "page-capture-v1", "tool": "playwright",
    "url": page.url, "title": await page.title(),
    "text": await page.locator("body").inner_text(),
}
```

For Crawlee or another crawler, write these fields from your request handler. The upstream runtime, API charges, licenses, browser installation, scope controls and data handling remain your external deployment's responsibility. These bridges do not import those projects' source code or transfer their runtime capabilities into this application.

```powershell
.venv\Scripts\osint.exe init --accept-policy
.venv\Scripts\osint.exe import-results examples\extraction\firecrawl.json --tool firecrawl --query example.org --type domain --purpose "Synthetic crawler integration test" --authorized
```

## Limits and remaining work

- Native collection is bounded HTTPS retrieval with exact host scope, public DNS pinning, robots rules, content limits and request budgets. Optional Chromium rendering is constrained as described above. Infinite scroll, form interaction, proxy rotation and persistent upstream spider sessions are not implemented.
- Browser agents, LLM extraction engines, Firecrawl cloud/self-hosted APIs, and Crawl4AI browser execution remain external. Capture/import support must not be described as native execution of those tools.
- JSON-LD is quoted publisher data. Up to 25 blocks, 32 KB per block and 64 KB per page are retained, with warnings for omitted/malformed blocks. JSON-LD contexts are not dereferenced. Names and phone/email ownership are not inferred from those records.
- Existing framework jobs and case history support scheduled rechecks, but changedetection.io's visual diff/notifications and upstream crawl checkpoint/resume systems are not integrated.
- External scanner engines such as BBOT, Social Analyzer, MOSINT and Sublist3r do not have native runners or dedicated parsers in this release. The coverage map identifies these gaps explicitly.
- These parsers cannot recover private data or guarantee discovery of a person's emails from a phone number. Extractor accuracy depends on the page structure and requires review.

## Primary references

- [Scrapling parser and adaptive relocation API](https://scrapling.readthedocs.io/en/latest/api-reference/selector.html)
- [Trafilatura extraction functions](https://trafilatura.readthedocs.io/en/latest/corefunctions.html)
- [Crawl4AI CrawlResult contract](https://docs.crawl4ai.com/core/crawler-result/)
- [Firecrawl scrape response](https://docs.firecrawl.dev/api-reference/endpoint/scrape)
- [Playwright request routing](https://playwright.dev/python/docs/network)

See `docs/validation-v08.md` for the checks performed on this release. Repository popularity is not treated as a reliability or completeness guarantee.
