"""Explicit interoperability map, not a claim of upstream feature parity."""


def repository_coverage():
    rows = [
        ("D4Vinci/Scrapling", "native subset", "scrapling_pages; extract-page CSS/XPath and explicit reference relocation", "Fetcher sessions, stealth, proxy rotation, MCP, persistent spiders are not integrated"),
        ("adbar/trafilatura", "native subset", "trafilatura_pages; local main text and Markdown extraction", "No autonomous crawling through Trafilatura's downloader"),
        ("scrapy/scrapy", "native subset + import", "scrapy_pages selectors/spider parsing; public-page-v1 phone import", "Scrapy scheduler, middleware, pipelines and browser plugins are not embedded"),
        ("unclecode/crawl4ai", "offline import", "crawl4ai: successful CrawlResult JSON/JSONL", "Run crawler separately; no embedded browser or LLM extraction"),
        ("firecrawl/firecrawl", "offline import", "firecrawl: scrape/crawl data with metadata.sourceURL", "Cloud/self-hosted APIs, search and interaction are not called"),
        ("apify/crawlee", "capture bridge", "page_capture: convert your dataset items to page-capture-v1", "No native dataset, browser-pool or queue execution"),
        ("ScrapeGraphAI/Scrapegraph-ai", "capture bridge", "page_capture: export source page text with tool=scrapegraph-ai", "LLM-generated fields are not promoted to verified entities; model runner not integrated"),
        ("browserbase/stagehand", "capture bridge", "page_capture: export captured text with tool=stagehand", "No act/observe/extract agent execution"),
        ("browser-use/browser-use", "capture bridge", "page_capture: export source text with tool=browser-use", "No autonomous browser agent execution"),
        ("microsoft/playwright-python", "native subset + capture bridge", "playwright_pages: scoped Chromium rendering; page_capture imports", "No login, forms, cross-origin assets, URL queries, infinite scroll, screenshots or arbitrary browser agents"),
        ("puppeteer/puppeteer", "capture bridge", "page_capture with tool=puppeteer", "Node browser runtime remains external"),
        ("SeleniumHQ/selenium", "capture bridge", "page_capture with tool=selenium", "WebDriver runtime remains external"),
        ("gocolly/colly", "capture bridge", "page_capture with tool=colly", "Go crawler remains external"),
        ("go-rod/rod", "capture bridge", "page_capture with tool=rod", "Go browser runtime remains external"),
        ("MechanicalSoup/MechanicalSoup", "capture bridge", "page_capture with tool=mechanicalsoup", "No form submission or authenticated sessions"),
        ("mherrmann/helium", "capture bridge", "page_capture with tool=helium", "Browser runtime remains external"),
        ("sherlock-project/sherlock", "offline import", "sherlock: positive-row CSV", "No embedded account enumeration"),
        ("soxoj/maigret", "offline import", "maigret: simple JSON", "No embedded recursive person enrichment"),
        ("smicallef/spiderfoot", "offline import", "spiderfoot: scanexportjsonmulti subset", "SpiderFoot modules and scan engine remain external"),
        ("laramies/theHarvester", "offline import", "theharvester: 5.0 completed-result JSONL", "Upstream provider engine remains external"),
        ("owasp-amass/amass", "offline import", "amass: v5 oam_subs name lines", "No active enumeration engine"),
        ("projectdiscovery/subfinder", "reviewed runner + import", "subfinder: approved local executable hash or JSONL", "Binary installation and operator review required"),
        ("lc/gau", "reviewed runner + import", "gau_runner: approved local executable; gau URL-line import", "Runner limited to Wayback provider"),
        ("tomnomnom/waybackurls", "offline import", "waybackurls: URL lines", "No embedded runner"),
        ("projectdiscovery/uncover", "offline import", "uncover: sources.Result JSONL", "No embedded runner or port scanning"),
        ("lanmaster53/recon-ng", "offline import", "recon_ng: scoped hosts/contacts CSV", "Recon-ng modules remain external"),
        ("s0md3v/Photon", "offline import", "photon: named-dataset JSON", "Internal URLs/subdomains subset only"),
        ("WebBreacher/WhatsMyName", "offline registry import", "whatsmyname: local registry builds candidate URLs", "Candidate URLs do not assert account existence"),
        ("OpenCTI-Platform/opencti", "import/export", "opencti STIX 2.1 and configured export utilities", "No OpenCTI server bundled"),
        ("MISP/MISP", "import/export", "MISP event subset with restrictions retained", "No MISP server bundled"),
        ("dgtlmoon/changedetection.io", "not integrated", "Framework jobs and case history provide scheduled rechecks", "No changedetection.io visual diff, notification or API connector"),
        ("sundowndev/phoneinfoga", "not integrated", "Framework has independent local phone metadata and scoped page evidence", "No PhoneInfoga runner; no guaranteed owner or email discovery"),
        ("blacklanternsecurity/bbot", "not integrated", "Use a reviewed canonical Finding export if needed", "No automatic recursive scan engine or native export parser"),
        ("qeeqbox/social-analyzer", "not integrated", "No native connector", "No Social Analyzer feature parity"),
        ("alpkeskin/mosint", "not integrated", "Independent framework email DNS/provider sources", "No MOSINT runner or native export parser"),
        ("aboul3la/Sublist3r", "not integrated", "Independent framework DNS/certificate sources", "No Sublist3r runner or native export parser"),
        ("projectdiscovery/httpx", "not integrated", "No native connector", "Active probing remains external"),
        ("browserless/browserless", "not integrated", "No remote browser service connector", "Review current license and deployment terms separately"),
        ("lexiforest/curl_cffi", "not integrated", "Framework uses its existing pinned HTTP transport", "No TLS impersonation or separate transport"),
        ("berstend/puppeteer-extra", "not integrated", "Browser capture bridge does not load plugins", "No stealth plugin integration"),
        ("ultrafunkamsterdam/undetected-chromedriver", "not integrated", "No native connector", "No detection-evasion browser integration"),
        ("Kaliiiiiiiiii-Vinyzu/patchright", "not integrated", "No native connector", "No patched browser integration"),
        ("jivoi/awesome-osint", "reference directory", "Research reference", "A directory is not an executable integration"),
        ("lockfale/OSINT-Framework", "reference directory", "Research reference", "A directory is not an executable integration"),
        ("bellingcat/toolkit", "reference directory", "Research reference", "A directory is not an executable integration"),
    ]
    result = [{"repository": repo, "url": "https://github.com/" + repo, "status": status,
               "available": available, "remaining": remaining} for repo, status, available, remaining in rows]
    for row in research_projects():
        result.append({**row, "available": "Silent plain output importer" if row["status"] == "offline import" else
                       "Research reference only" if row["status"] == "reference" else "No upstream integration",
                       "remaining": row["decision"]})
    return result


def research_projects():
    import json
    from importlib.resources import files
    return json.loads(files("osint_framework").joinpath("data/research-projects.json").read_text(encoding="utf-8"))
