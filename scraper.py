import asyncio
from collections import deque
import hashlib
import json
import logging
import os
from typing import Any, Optional, Tuple
from urllib.parse import urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession
import trafilatura

from schemas import CrawlRequest, CrawlResponse, CrawlStats, ScrapeResponse, Settings
from security import (
    SecurityError,
    check_content_type,
    check_size_budget,
    inspect_waf_status,
    validate_url,
)
from stealth_engine import StealthBrowserEngine, load_stealth_settings
from storage import StorageManager
from waf_session import WafSessionStore, jitter_sleep

logger = logging.getLogger(__name__)


def compute_sha256(text: str) -> str:
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_metadata_and_links(html: str, base_url: str) -> Tuple[str, list[str], list[dict[str, Any]]]:
    """Extract page title, deduplicated same-domain links, and JSON-LD blocks using BeautifulSoup (lxml)."""
    soup = BeautifulSoup(html, "lxml")

    title = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()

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

        stealth_cfg = load_stealth_settings()
        self.proxy_url: Optional[str] = stealth_cfg["proxy_url"]
        self.manual_captcha_wait_sec: float = float(os.getenv("MANUAL_CAPTCHA_WAIT_SEC", "0"))

        self.waf_store = WafSessionStore(default_ttl_sec=1200)
        self.stealth_engine = StealthBrowserEngine(
            profile_dir=stealth_cfg["profile_dir"],
            headless=stealth_cfg["headless"],
            proxy_url=self.proxy_url,
            session_store=self.waf_store,
        )
        self._stealth_ready = False

    @property
    def playwright_available(self) -> bool:
        return self._stealth_ready

    async def start(self) -> None:
        """Mark Patchright ready; Chrome launches lazily on the first Tier 2 request."""
        self._stealth_ready = True
        logger.info("Patchright Chrome stealth engine configured (lazy start).")

    async def close(self) -> None:
        await self.stealth_engine.close()
        self._stealth_ready = False

    async def _fetch_tier1(
        self,
        url: str,
        max_file_size_mb: float,
    ) -> Tuple[Optional[str], Optional[int], int, str, Optional[str], bool]:
        """
        Tier 1 fetch using curl_cffi with Chrome TLS impersonation and cached AWS WAF / Cloudflare cookies.
        Returns: (body_text, status_code, bytes_downloaded, content_type, warning, should_escalate)
        """
        domain = urlparse(url).netloc.lower()
        clearance = self.waf_store.get(domain, self.proxy_url)

        req_headers = {"User-Agent": clearance.user_agent} if clearance else None
        req_cookies = clearance.cookies if clearance else None
        proxies = (
            {"http": self.proxy_url, "https": self.proxy_url}
            if self.proxy_url
            else None
        )

        try:
            async with AsyncSession(impersonate="chrome") as session:
                response = await session.get(
                    url,
                    timeout=15,
                    allow_redirects=True,
                    headers=req_headers,
                    cookies=req_cookies,
                    proxies=proxies,
                )
        except Exception as exc:
            return None, None, 0, "", f"Tier 1 network error: {exc}", True

        status_code = response.status_code
        headers = dict(response.headers)
        lower_headers = {k.lower(): v for k, v in headers.items()}
        content_type = lower_headers.get("content-type", "")
        raw_bytes = response.content or b""
        byte_count = len(raw_bytes)

        # Detect Cloudflare challenges (403/503 with cf-mitigated header or challenge HTML)
        cf_mitigated = lower_headers.get("cf-mitigated", "").lower()
        is_cf_challenge = cf_mitigated == "challenge"
        if not is_cf_challenge and status_code in (403, 503):
            snippet = (response.text or "")[:4000]
            is_cf_challenge = any(
                marker in snippet
                for marker in ("_cf_chl_opt", "Just a moment...", "challenges.cloudflare.com")
            )

        if is_cf_challenge:
            if clearance:
                self.waf_store.invalidate(domain, self.proxy_url)
            return None, status_code, byte_count, content_type, f"Tier 1 hit Cloudflare challenge ({status_code}); escalating to Tier 2.", True

        # Check AWS WAF / Firewall status
        waf_action, waf_msg = inspect_waf_status(status_code, headers)
        amzn_action = lower_headers.get("x-amzn-waf-action", "").lower()

        if waf_action == "block":
            # Escalate Tier 1 403s or AWS WAF CAPTCHA (e.g. HTTP 405) to real Chrome (Tier 2)
            if status_code == 403 or amzn_action == "captcha":
                if clearance:
                    self.waf_store.invalidate(domain, self.proxy_url)
                return None, status_code, byte_count, content_type, f"Tier 1 got {status_code}/{amzn_action or 'block'}; escalating to Tier 2.", True
            return None, status_code, byte_count, content_type, waf_msg, False

        if waf_action == "escalate":
            self.waf_store.invalidate(domain, self.proxy_url)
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
        Tier 2 fetch using Patchright Chrome with AWS WAF + Cloudflare clearance and session caching.
        Returns: (rendered_html, status_code, bytes_downloaded, warning)
        """
        if not self.playwright_available:
            return None, None, 0, "Tier 2 Patchright stealth engine is unavailable."

        try:
            stealth_res = await self.stealth_engine.fetch_and_clear(
                url=url,
                timeout_ms=self.settings.playwright_timeout_ms,
                challenge_wait_sec=15.0,
                manual_captcha_wait_sec=self.manual_captcha_wait_sec,
            )

            status_code = stealth_res["status_code"] or None
            if stealth_res["warning"]:
                return None, status_code, 0, f"Tier 2 blocked: {stealth_res['warning']}"

            if status_code in (403, 429):
                _, waf_msg = inspect_waf_status(status_code, {})
                return None, status_code, 0, f"Tier 2 blocked: {waf_msg}"

            html = stealth_res["html"]
            byte_count = len(html.encode("utf-8"))

            size_warning = check_size_budget(byte_count, max_file_size_mb)
            if size_warning:
                return None, status_code, byte_count, size_warning

            return html, status_code, byte_count, None
        except Exception as exc:
            return None, None, 0, f"Tier 2 Patchright error: {exc}"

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

        # 2. Tier 1 attempt (curl_cffi + cached AWS WAF / Cloudflare cookies)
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

        # 3. Tier 2 fallback (Patchright Chrome) if allowed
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
        """Bounded same-domain BFS crawl with randomized jitter and page/data budgets."""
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

            if queue and len(pages) < req.max_pages and total_bytes < max_total_bytes and delay_sec > 0:
                await jitter_sleep(delay_sec, delay_sec * 1.8)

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
