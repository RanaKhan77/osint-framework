"""Page-boundary crawl recovery; in-flight pages remain pending until committed."""

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .core.schema import Finding


class FrontierState(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contract: int = 1
    pending: list[str] = Field(max_length=20)
    queued: list[str] = Field(max_length=20)
    visited: int = Field(default=0, ge=0, le=20)
    findings: list[Finding] = Field(default_factory=list, max_length=2001)

    @model_validator(mode="after")
    def consistent(self):
        if self.contract != 1 or len(set(self.queued)) != len(self.queued):
            raise ValueError("Unsupported or inconsistent crawl recovery state")
        if len(set(self.pending)) != len(self.pending) or not set(self.pending) <= set(self.queued):
            raise ValueError("Invalid pending crawl URLs")
        if self.visited + len(self.pending) != len(self.queued):
            raise ValueError("Crawl progress is inconsistent")
        return self


class CrawlFrontier:
    def __init__(self, source, seed, context, http):
        from urllib.parse import urlsplit

        from .modules.webpage import _page_url

        self.source, self.limit = source, context.max_pages
        self.checkpoint = getattr(http, "checkpoint", None)
        saved = self.checkpoint.data.get("frontiers", {}).get(source) if self.checkpoint else None
        self.state = FrontierState.model_validate(saved or {"pending": [seed], "queued": [seed]})
        origin = ("https", urlsplit(seed).hostname, 443)
        if (not self.state.queued or self.state.queued[0] != seed or len(self.state.queued) > self.limit
                or len(self.state.findings) > context.max_findings + 1
                or any(_page_url(url, origin) != url for url in self.state.queued)
                or any(f.source != source or f.evidence_url not in self.state.queued for f in self.state.findings)):
            raise ValueError("Recovered crawler state is outside the approved scope")
        self.findings = self.state.findings
        self._save()

    @property
    def next_url(self):
        return self.state.pending[0] if self.state.pending else None

    def enqueue(self, url):
        if url not in self.state.queued and len(self.state.queued) < self.limit:
            self.state.queued.append(url)
            self.state.pending.append(url)

    def complete_page(self):
        self.state.pending.pop(0)
        self.state.visited += 1
        self._save()

    def _save(self):
        if self.checkpoint is not None:
            # JSON copy avoids mutating the last committed frontier while parsing the next page.
            self.checkpoint.data.setdefault("frontiers", {})[self.source] = self.state.model_dump(mode="json")
            self.checkpoint._save()
