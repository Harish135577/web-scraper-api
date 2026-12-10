import asyncio
from collections import deque
import hashlib
import json
import logging
from typing import Any, Optional, Tuple
from urllib.parse import urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession
from playwright.async_api import Browser, Playwright, async_playwright
import trafilatura

from schemas import CrawlRequest, CrawlResponse, CrawlStats, ScrapeResponse, Settings
from security import (
    SecurityError,
    check_content_type,
    check_size_budget,
    inspect_waf_status,
    validate_url,
)
from storage import StorageManager

logger = logging.getLogger(__name__)


def compute_sha256(text: str) -> str:
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_metadata_and_links(html: str, base_url: str) -> Tuple[str, list[str], list[dict[str, Any]]]:
    """Extract page title, deduplicated same-domain links, and JSON-LD blocks using BeautifulSoup (lxml)."""
    soup = BeautifulSoup(html, "lxml")

    # 1. Title
    title = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()

    # 2. Same-domain links
    base_domain = urlparse(base_url).netloc.lower()
    seen_links: set[str] = set()
    links: list[str] = []

    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absolute_url, _ = urldefrag(urljoin(base_url, href))
        parsed = urlparse(absolute_url)
        if parsed.scheme in ("http", "https") and parsed.netloc.lower() == base_domain:
            if absolute_url not in seen_links:
                seen_links.add(absolute_url)
                links.append(absolute_url)

    # 3. JSON-LD metadata
    json_ld_items: list[dict[str, Any]] = []
    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        raw_json = script.string or script.get_text()
        if not raw_json or not raw_json.strip():
            continue
        try:
            parsed_json = json.loads(raw_json)
            if isinstance(parsed_json, dict):
                json_ld_items.append(parsed_json)
            elif isinstance(parsed_json, list):
                json_ld_items.extend(item for item in parsed_json if isinstance(item, dict))
        except json.JSONDecodeError:
            continue

    return title, links, json_ld_items


def html_to_markdown(html: str, url: str) -> str:
    """Convert raw HTML to clean Markdown via trafilatura, preserving tables and stripping boilerplate."""
    extracted = trafilatura.extract(
        html,
        url=url,
        output_format="markdown",
        include_tables=True,
        include_links=False,
        include_comments=False,
    )
    return (extracted or "").strip()


class ScraperEngine:
    def __init__(self, settings: Settings, storage: StorageManager) -> None:
        self.settings = settings
        self.storage = storage
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None

    @property
    def playwright_available(self) -> bool:
        return self._browser is not None and self._browser.is_connected()

    async def start(self) -> None:
        """Launch a single shared ARM64 Chromium instance for Tier 2 fallback."""
        try:
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(headless=True)
            logger.info("Playwright ARM64 Chromium launched successfully.")
        except Exception as exc:
            logger.warning("Playwright failed to start; Tier 2 fallback disabled: %s", exc)
            self._browser = None

    async def close(self) -> None:
        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None

    async def _fetch_tier1(
        self,
        url: str,
        max_file_size_mb: float,
    ) -> Tuple[Optional[str], Optional[int], int, str, Optional[str], bool]:
        """
        Tier 1 fetch using curl_cffi with Chrome TLS impersonation.
        Returns: (body_text, status_code, bytes_downloaded, content_type, warning, should_escalate)
        """
        try:
            async with AsyncSession(impersonate="chrome") as session:
                response = await session.get(url, timeout=15, allow_redirects=True)
        except Exception as exc:
            return None, None, 0, "", f"Tier 1 network error: {exc}", True

        status_code = response.status_code
        headers = dict(response.headers)
        content_type = headers.get("content-type", headers.get("Content-Type", ""))
        raw_bytes = response.content or b""
        byte_count = len(raw_bytes)

        # Check WAF / Firewall status first
        waf_action, waf_msg = inspect_waf_status(status_code, headers)
        if waf_action == "block":
            return None, status_code, byte_count, content_type, waf_msg, False
        if waf_action == "escalate":
            return None, status_code, byte_count, content_type, waf_msg, True

        # Check blocked media types and size budget
        ct_warning = check_content_type(content_type)
        if ct_warning:
            return None, status_code, byte_count, content_type, ct_warning, False

        size_warning = check_size_budget(byte_count, max_file_size_mb)
        if size_warning:
            return None, status_code, byte_count, content_type, size_warning, False

        return response.text, status_code, byte_count, content_type, None, False

    async def _fetch_tier2(
        self,
        url: str,
        max_file_size_mb: float,
    ) -> Tuple[Optional[str], Optional[int], int, Optional[str]]:
        """
        Tier 2 fetch using an isolated Playwright Chromium context.
        Returns: (rendered_html, status_code, bytes_downloaded, warning)
        """
        if not self.playwright_available or self._browser is None:
            return None, None, 0, "Tier 2 Playwright is unavailable."

        context = await self._browser.new_context(
            viewport={"width": 1280, "height": 800},
            locale="en-US",
        )
        try:
            page = await context.new_page()

            # Block heavy non-text assets to save bandwidth and speed up rendering
            await page.route(
                "**/*",
                lambda route: route.abort()
                if route.request.resource_type in ("image", "media", "font")
                else route.continue_(),
            )

            response = await page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=self.settings.playwright_timeout_ms,
            )

            # Allow JS frameworks or WAF proof-of-work challenges to settle
            try:
                await page.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                await page.wait_for_timeout(1500)

            status_code = response.status if response else None
            headers = await response.all_headers() if response else {}

            if status_code is not None:
                waf_action, waf_msg = inspect_waf_status(status_code, headers)
                if waf_action == "block":
                    return None, status_code, 0, f"Tier 2 blocked: {waf_msg}"

            html = await page.content()
            byte_count = len(html.encode("utf-8"))

            size_warning = check_size_budget(byte_count, max_file_size_mb)
            if size_warning:
                return None, status_code, byte_count, size_warning

            return html, status_code, byte_count, None
        except Exception as exc:
            return None, None, 0, f"Tier 2 Playwright error: {exc}"
        finally:
            await context.close()

    async def scrape_url(
        self,
        url: str,
        max_file_size_mb: float = 5.0,
        allow_playwright_fallback: bool = True,
    ) -> ScrapeResponse:
        # 1. SSRF & URL validation
        try:
            await validate_url(url)
        except SecurityError as exc:
            return ScrapeResponse(url=url, tier_used="NONE", warning=str(exc))

        # 2. Tier 1 attempt (curl_cffi)
        body, status_code, byte_count, content_type, t1_warning, should_escalate = await self._fetch_tier1(
            url, max_file_size_mb
        )

        # Hard block or budget violation -> stop immediately, no retry
        if t1_warning and not should_escalate:
            result = ScrapeResponse(
                url=url,
                tier_used="T1_CURL_CFFI",
                status_code=status_code,
                bytes_downloaded=byte_count,
                warning=t1_warning,
            )
            await self.storage.save_page(result)
            return result

        # Structured non-HTML data (JSON, XML, plain text, Markdown) -> return directly
        mime = content_type.split(";")[0].strip().lower()
        if body is not None and mime in ("application/json", "text/plain", "text/markdown", "application/xml", "text/xml"):
            markdown = body.strip()
            result = ScrapeResponse(
                url=url,
                title="",
                markdown=markdown,
                links=[],
                json_ld=[],
                content_hash=compute_sha256(markdown),
                tier_used="T1_CURL_CFFI",
                status_code=status_code,
                bytes_downloaded=byte_count,
            )
            await self.storage.save_page(result)
            return result

        # Parse Tier 1 HTML if we received it
        t1_title, t1_links, t1_json_ld, t1_markdown = "", [], [], ""
        if body is not None and not should_escalate:
            t1_markdown = html_to_markdown(body, url)
            t1_title, t1_links, t1_json_ld = extract_metadata_and_links(body, url)
            if len(t1_markdown) >= self.settings.min_text_density_chars:
                result = ScrapeResponse(
                    url=url,
                    title=t1_title,
                    markdown=t1_markdown,
                    links=t1_links,
                    json_ld=t1_json_ld,
                    content_hash=compute_sha256(t1_markdown),
                    tier_used="T1_CURL_CFFI",
                    status_code=status_code,
                    bytes_downloaded=byte_count,
                )
                await self.storage.save_page(result)
                return result
            should_escalate = True

        # 3. Tier 2 fallback (Playwright ARM64) if allowed
        if should_escalate and allow_playwright_fallback and self.playwright_available:
            html, t2_status, t2_bytes, t2_warning = await self._fetch_tier2(url, max_file_size_mb)
            if html is not None:
                t2_markdown = html_to_markdown(html, url)
                t2_title, t2_links, t2_json_ld = extract_metadata_and_links(html, url)
                result = ScrapeResponse(
                    url=url,
                    title=t2_title,
                    markdown=t2_markdown,
                    links=t2_links,
                    json_ld=t2_json_ld,
                    content_hash=compute_sha256(t2_markdown),
                    tier_used="T2_PLAYWRIGHT",
                    status_code=t2_status,
                    bytes_downloaded=t2_bytes,
                    warning=t2_warning,
                )
                await self.storage.save_page(result)
                return result

            # Tier 2 failed; return best available info with warning
            result = ScrapeResponse(
                url=url,
                title=t1_title,
                markdown=t1_markdown,
                links=t1_links,
                json_ld=t1_json_ld,
                content_hash=compute_sha256(t1_markdown),
                tier_used="T2_PLAYWRIGHT",
                status_code=t2_status or status_code,
                bytes_downloaded=t2_bytes or byte_count,
                warning=t2_warning or t1_warning,
            )
            await self.storage.save_page(result)
            return result

        # Fallback disabled or unavailable -> return Tier 1 result
        result = ScrapeResponse(
            url=url,
            title=t1_title,
            markdown=t1_markdown,
            links=t1_links,
            json_ld=t1_json_ld,
            content_hash=compute_sha256(t1_markdown),
            tier_used="T1_CURL_CFFI",
            status_code=status_code,
            bytes_downloaded=byte_count,
            warning=t1_warning or "Low text density; Playwright fallback disabled or unavailable.",
        )
        await self.storage.save_page(result)
        return result

    async def crawl(self, req: CrawlRequest) -> CrawlResponse:
        """Bounded same-domain BFS crawl with polite throttling and page/data budgets."""
        start_url = str(req.url)
        delay_sec = req.delay_sec if req.delay_sec is not None else self.settings.default_crawl_delay_sec
        max_total_bytes = int(req.max_data_mb * 1024 * 1024)

        queue: deque[str] = deque([start_url])
        visited: set[str] = {start_url}
        pages: list[ScrapeResponse] = []

        total_bytes = 0
        succeeded = 0
        failed = 0
        stopped_reason = "queue_exhausted"

        while queue:
            if len(pages) >= req.max_pages:
                stopped_reason = "max_pages_reached"
                break
            if total_bytes >= max_total_bytes:
                stopped_reason = "max_data_mb_reached"
                break

            current_url = queue.popleft()
            page_result = await self.scrape_url(
                url=current_url,
                max_file_size_mb=req.max_file_size_mb,
                allow_playwright_fallback=req.allow_playwright_fallback,
            )
            pages.append(page_result)
            total_bytes += page_result.bytes_downloaded

            if page_result.warning and not page_result.markdown:
                failed += 1
            else:
                succeeded += 1
                for link in page_result.links:
                    if link not in visited:
                        visited.add(link)
                        queue.append(link)

            # Polite delay between requests
            if queue and len(pages) < req.max_pages and total_bytes < max_total_bytes and delay_sec > 0:
                await asyncio.sleep(delay_sec)

        return CrawlResponse(
            start_url=start_url,
            stats=CrawlStats(
                pages_requested=len(pages),
                pages_succeeded=succeeded,
                pages_failed=failed,
                total_bytes_downloaded=total_bytes,
                stopped_reason=stopped_reason,
            ),
            pages=pages,
        )
