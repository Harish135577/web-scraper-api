import os
from typing import Any
import httpx


class ScraperServiceError(Exception):
    """Raised when the web-scraper-api microservice is unreachable or returns an error."""


class ScraperClient:
    def __init__(
        self,
        base_url: str | None = None,
        scrape_timeout_sec: float = 45.0,
        crawl_timeout_sec: float = 180.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("SCRAPER_API_URL", "http://127.0.0.1:8001")).rstrip("/")
        self.scrape_timeout_sec = scrape_timeout_sec
        self.crawl_timeout_sec = crawl_timeout_sec

    async def health(self) -> dict[str, Any]:
        """Check whether the scraper microservice, Playwright, and DB are ready."""
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{self.base_url}/health")
                resp.raise_for_status()
                return resp.json()
        except httpx.HTTPError as exc:
            raise ScraperServiceError(f"Scraper service health check failed: {exc}") from exc

    async def scrape(
        self,
        url: str,
        max_file_size_mb: float = 5.0,
        allow_playwright_fallback: bool = True,
    ) -> dict[str, Any]:
        """Scrape a single URL via POST /api/scrape."""
        payload = {
            "url": url,
            "max_file_size_mb": max_file_size_mb,
            "allow_playwright_fallback": allow_playwright_fallback,
        }
        try:
            async with httpx.AsyncClient(timeout=self.scrape_timeout_sec) as client:
                resp = await client.post(f"{self.base_url}/api/scrape", json=payload)
                resp.raise_for_status()
                return resp.json()
        except httpx.HTTPError as exc:
            raise ScraperServiceError(f"Single-page scrape failed for {url}: {exc}") from exc

    async def crawl(
        self,
        url: str,
        max_pages: int = 10,
        max_data_mb: float = 20.0,
        max_file_size_mb: float = 5.0,
        allow_playwright_fallback: bool = True,
        delay_sec: float | None = None,
    ) -> dict[str, Any]:
        """Run a bounded same-domain BFS crawl via POST /api/crawl."""
        payload: dict[str, Any] = {
            "url": url,
            "max_pages": max_pages,
            "max_data_mb": max_data_mb,
            "max_file_size_mb": max_file_size_mb,
            "allow_playwright_fallback": allow_playwright_fallback,
        }
        if delay_sec is not None:
            payload["delay_sec"] = delay_sec

        try:
            async with httpx.AsyncClient(timeout=self.crawl_timeout_sec) as client:
                resp = await client.post(f"{self.base_url}/api/crawl", json=payload)
                resp.raise_for_status()
                return resp.json()
        except httpx.HTTPError as exc:
            raise ScraperServiceError(f"Crawl failed for {url}: {exc}") from exc


def to_rag_documents(
    scraper_response: dict[str, Any],
    existing_hashes: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Convert a /api/scrape or /api/crawl response into deduplicated RAG documents.
    Returns: (documents, skipped_pages)
    """
    pages = scraper_response.get("pages", [scraper_response])
    seen_hashes = set(existing_hashes or set())

    documents: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for page in pages:
        markdown = (page.get("markdown") or "").strip()
        content_hash = page.get("content_hash") or ""
        url = page.get("url") or ""

        if not markdown:
            skipped.append({"url": url, "reason": page.get("warning") or "empty_markdown"})
            continue

        if content_hash and content_hash in seen_hashes:
            skipped.append({"url": url, "reason": "duplicate_content_hash"})
            continue

        if content_hash:
            seen_hashes.add(content_hash)

        documents.append(
            {
                "text": markdown,
                "metadata": {
                    "source_url": url,
                    "title": page.get("title") or "",
                    "content_hash": content_hash,
                    "tier_used": page.get("tier_used") or "NONE",
                    "status_code": page.get("status_code"),
                    "json_ld": page.get("json_ld") or [],
                },
            }
        )

    return documents, skipped
