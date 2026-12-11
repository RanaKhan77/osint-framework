# Repository coverage in v0.8

Native subsets, imports and export bridges are distinct. None of these statuses means full feature parity with the upstream project.

| Repository | Integration | Available | Remaining |
|---|---|---|---|
| [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling) | native subset | scrapling_pages; extract-page CSS/XPath and explicit reference relocation | Fetcher sessions, stealth, proxy rotation, MCP, persistent spiders are not integrated |
| [adbar/trafilatura](https://github.com/adbar/trafilatura) | native subset | trafilatura_pages; local main text and Markdown extraction | No autonomous crawling through Trafilatura's downloader |
| [scrapy/scrapy](https://github.com/scrapy/scrapy) | native subset + import | scrapy_pages selectors/spider parsing; public-page-v1 phone import | Scrapy scheduler, middleware, pipelines and browser plugins are not embedded |
| [unclecode/crawl4ai](https://github.com/unclecode/crawl4ai) | offline import | crawl4ai: successful CrawlResult JSON/JSONL | Run crawler separately; no embedded browser or LLM extraction |
| [firecrawl/firecrawl](https://github.com/firecrawl/firecrawl) | offline import | firecrawl: scrape/crawl data with metadata.sourceURL | Cloud/self-hosted APIs, search and interaction are not called |
| [apify/crawlee](https://github.com/apify/crawlee) | capture bridge | page_capture: convert your dataset items to page-capture-v1 | No native dataset, browser-pool or queue execution |
| [ScrapeGraphAI/Scrapegraph-ai](https://github.com/ScrapeGraphAI/Scrapegraph-ai) | capture bridge | page_capture: export source page text with tool=scrapegraph-ai | LLM-generated fields are not promoted to verified entities; model runner not integrated |
| [browserbase/stagehand](https://github.com/browserbase/stagehand) | capture bridge | page_capture: export captured text with tool=stagehand | No act/observe/extract agent execution |
| [browser-use/browser-use](https://github.com/browser-use/browser-use) | capture bridge | page_capture: export source text with tool=browser-use | No autonomous browser agent execution |
| [microsoft/playwright-python](https://github.com/microsoft/playwright-python) | native subset + capture bridge | playwright_pages: scoped Chromium rendering; page_capture imports | No login, forms, cross-origin assets, URL queries, infinite scroll, screenshots or arbitrary browser agents |
| [puppeteer/puppeteer](https://github.com/puppeteer/puppeteer) | capture bridge | page_capture with tool=puppeteer | Node browser runtime remains external |
| [SeleniumHQ/selenium](https://github.com/SeleniumHQ/selenium) | capture bridge | page_capture with tool=selenium | WebDriver runtime remains external |
| [gocolly/colly](https://github.com/gocolly/colly) | capture bridge | page_capture with tool=colly | Go crawler remains external |
| [go-rod/rod](https://github.com/go-rod/rod) | capture bridge | page_capture with tool=rod | Go browser runtime remains external |
| [MechanicalSoup/MechanicalSoup](https://github.com/MechanicalSoup/MechanicalSoup) | capture bridge | page_capture with tool=mechanicalsoup | No form submission or authenticated sessions |
| [mherrmann/helium](https://github.com/mherrmann/helium) | capture bridge | page_capture with tool=helium | Browser runtime remains external |
| [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) | offline import | sherlock: positive-row CSV | No embedded account enumeration |
| [soxoj/maigret](https://github.com/soxoj/maigret) | offline import | maigret: simple JSON | No embedded recursive person enrichment |
| [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot) | offline import | spiderfoot: scanexportjsonmulti subset | SpiderFoot modules and scan engine remain external |
| [laramies/theHarvester](https://github.com/laramies/theHarvester) | offline import | theharvester: 5.0 completed-result JSONL | Upstream provider engine remains external |
| [owasp-amass/amass](https://github.com/owasp-amass/amass) | offline import | amass: v5 oam_subs name lines | No active enumeration engine |
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) | reviewed runner + import | subfinder: approved local executable hash or JSONL | Binary installation and operator review required |
| [lc/gau](https://github.com/lc/gau) | reviewed runner + import | gau_runner: approved local executable; gau URL-line import | Runner limited to Wayback provider |
| [tomnomnom/waybackurls](https://github.com/tomnomnom/waybackurls) | offline import | waybackurls: URL lines | No embedded runner |
| [projectdiscovery/uncover](https://github.com/projectdiscovery/uncover) | offline import | uncover: sources.Result JSONL | No embedded runner or port scanning |
| [lanmaster53/recon-ng](https://github.com/lanmaster53/recon-ng) | offline import | recon_ng: scoped hosts/contacts CSV | Recon-ng modules remain external |
| [s0md3v/Photon](https://github.com/s0md3v/Photon) | offline import | photon: named-dataset JSON | Internal URLs/subdomains subset only |
| [WebBreacher/WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | offline registry import | whatsmyname: local registry builds candidate URLs | Candidate URLs do not assert account existence |
| [OpenCTI-Platform/opencti](https://github.com/OpenCTI-Platform/opencti) | import/export | opencti STIX 2.1 and configured export utilities | No OpenCTI server bundled |
| [MISP/MISP](https://github.com/MISP/MISP) | import/export | MISP event subset with restrictions retained | No MISP server bundled |
| [dgtlmoon/changedetection.io](https://github.com/dgtlmoon/changedetection.io) | not integrated | Framework jobs and case history provide scheduled rechecks | No changedetection.io visual diff, notification or API connector |
| [sundowndev/phoneinfoga](https://github.com/sundowndev/phoneinfoga) | not integrated | Framework has independent local phone metadata and scoped page evidence | No PhoneInfoga runner; no guaranteed owner or email discovery |
| [blacklanternsecurity/bbot](https://github.com/blacklanternsecurity/bbot) | not integrated | Use a reviewed canonical Finding export if needed | No automatic recursive scan engine or native export parser |
| [qeeqbox/social-analyzer](https://github.com/qeeqbox/social-analyzer) | not integrated | No native connector | No Social Analyzer feature parity |
| [alpkeskin/mosint](https://github.com/alpkeskin/mosint) | not integrated | Independent framework email DNS/provider sources | No MOSINT runner or native export parser |
| [aboul3la/Sublist3r](https://github.com/aboul3la/Sublist3r) | not integrated | Independent framework DNS/certificate sources | No Sublist3r runner or native export parser |
| [projectdiscovery/httpx](https://github.com/projectdiscovery/httpx) | not integrated | No native connector | Active probing remains external |
| [browserless/browserless](https://github.com/browserless/browserless) | not integrated | No remote browser service connector | Review current license and deployment terms separately |
| [lexiforest/curl_cffi](https://github.com/lexiforest/curl_cffi) | not integrated | Framework uses its existing pinned HTTP transport | No TLS impersonation or separate transport |
| [berstend/puppeteer-extra](https://github.com/berstend/puppeteer-extra) | not integrated | Browser capture bridge does not load plugins | No stealth plugin integration |
| [ultrafunkamsterdam/undetected-chromedriver](https://github.com/ultrafunkamsterdam/undetected-chromedriver) | not integrated | No native connector | No detection-evasion browser integration |
| [Kaliiiiiiiiii-Vinyzu/patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright) | not integrated | No native connector | No patched browser integration |
| [jivoi/awesome-osint](https://github.com/jivoi/awesome-osint) | reference directory | Research reference | A directory is not an executable integration |
| [lockfale/OSINT-Framework](https://github.com/lockfale/OSINT-Framework) | reference directory | Research reference | A directory is not an executable integration |
| [bellingcat/toolkit](https://github.com/bellingcat/toolkit) | reference directory | Research reference | A directory is not an executable integration |
