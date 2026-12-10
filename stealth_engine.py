import asyncio
import logging
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from patchright.async_api import BrowserContext, Playwright, async_playwright

from waf_session import WafSessionStore, parse_playwright_proxy

logger = logging.getLogger("stealth_engine")


class StealthBrowserEngine:
    """
    Patchright-backed Chrome engine designed to clear AWS WAF JS challenges
    and export domain clearance cookies (aws-waf-token) back to Tier 1 curl_cffi.
    """

    def __init__(
        self,
        profile_dir: str = ".chrome_profile/default",
        headless: bool = False,
        proxy_url: str | None = None,
        session_store: WafSessionStore | None = None,
    ) -> None:
        self.profile_dir = str(Path(profile_dir).resolve())
        self.headless = headless
        self.proxy_url = proxy_url
        self.session_store = session_store or WafSessionStore()
        self._pw: Playwright | None = None
        self._context: BrowserContext | None = None
        self._start_lock = asyncio.Lock()

    async def start(self) -> None:
        async with self._start_lock:
            if self._context is not None:
                return
            Path(self.profile_dir).mkdir(parents=True, exist_ok=True)
            self._pw = await async_playwright().start()

            launch_kwargs: dict[str, Any] = {
                "user_data_dir": self.profile_dir,
                "channel": "chrome",
                "headless": self.headless,
                "no_viewport": True,
                # Do NOT pass custom user_agent or extra_http_headers here.
            }
            proxy_cfg = parse_playwright_proxy(self.proxy_url)
            if proxy_cfg:
                launch_kwargs["proxy"] = proxy_cfg

            self._context = await self._pw.chromium.launch_persistent_context(**launch_kwargs)
            logger.info("Patchright Chrome persistent context started (headless=%s)", self.headless)

    async def close(self) -> None:
        if self._context is not None:
            await self._context.close()
            self._context = None
        if self._pw is not None:
            await self._pw.stop()
            self._pw = None

    async def fetch_and_clear(
        self,
        url: str,
        timeout_ms: int = 30000,
        challenge_wait_sec: float = 15.0,
        manual_captcha_wait_sec: float = 0.0,
    ) -> dict[str, Any]:
        """
        Navigate to URL using real Chrome, wait out AWS WAF 202/challenge interstitials,
        cache the resulting aws-waf-token + User-Agent, and return rendered HTML.
        """
        await self.start()
        assert self._context is not None

        page = await self._context.new_page()
        domain = urlparse(url).netloc.lower()

        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            status_code = response.status if response else 0
            headers = {k.lower(): v for k, v in (response.headers.items() if response else [])}
            waf_action = headers.get("x-amzn-waf-action", "").lower()

            # Case 0: Immediate firewall block (403/429) with no solvable challenge
            if status_code in (403, 429) and waf_action not in ("challenge", "captcha"):
                self.session_store.invalidate(domain, self.proxy_url)
                return self._blocked_payload(url, status_code, f"HTTP {status_code} returned by target firewall.")

            # Case 1: Hard CAPTCHA triggered
            if waf_action == "captcha":
                if not self.headless and manual_captcha_wait_sec > 0:
                    logger.warning("AWS WAF CAPTCHA detected on %s. Waiting %.0fs for manual solve...", url, manual_captcha_wait_sec)
                    nav_statuses: list[int] = []
                    page.on(
                        "response",
                        lambda resp: nav_statuses.append(resp.status)
                        if resp.request.is_navigation_request()
                        else None,
                    )
                    solved = await self._wait_for_aws_token(url, manual_captcha_wait_sec)
                    if not solved:
                        return self._blocked_payload(url, status_code, "AWS WAF CAPTCHA timed out before solve.")
                    try:
                        await page.wait_for_load_state("networkidle", timeout=10000)
                    except Exception:
                        await page.wait_for_timeout(1500)
                    status_code = nav_statuses[-1] if nav_statuses else 200
                else:
                    return self._blocked_payload(url, status_code, "AWS WAF CAPTCHA required (set STEALTH_HEADLESS=false & manual_captcha_wait_sec > 0 or wire a solver API).")

            # Case 2: AWS WAF JS Challenge (HTTP 202 or x-amzn-waf-action: challenge)
            if status_code == 202 or waf_action == "challenge":
                logger.info("AWS WAF JS challenge detected on %s (status=%s). Waiting for aws-waf-token...", url, status_code)
                cleared = await self._wait_for_aws_token(url, challenge_wait_sec)
                if not cleared:
                    return self._blocked_payload(url, status_code, "AWS WAF JS challenge did not mint aws-waf-token within timeout.")

                # Allow post-challenge reload to settle
                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    await page.wait_for_timeout(1500)
                status_code = 200
            else:
                # Standard JS-rendered page settle
                try:
                    await page.wait_for_load_state("networkidle", timeout=8000)
                except Exception:
                    await page.wait_for_timeout(1000)

            html = await page.content()
            user_agent = await page.evaluate("() => navigator.userAgent")
            raw_cookies = await self._context.cookies([url])
            cookie_map = {c["name"]: c["value"] for c in raw_cookies}

            if cookie_map and 200 <= status_code < 400:
                self.session_store.set(
                    domain=domain,
                    cookies=cookie_map,
                    user_agent=user_agent,
                    proxy_url=self.proxy_url,
                )

            return {
                "url": page.url,
                "status_code": status_code,
                "html": html,
                "user_agent": user_agent,
                "has_aws_token": "aws-waf-token" in cookie_map,
                "cookie_count": len(cookie_map),
                "warning": None,
            }
        finally:
            await page.close()

    async def _wait_for_aws_token(self, url: str, max_wait_sec: float) -> bool:
        assert self._context is not None
        deadline = time.monotonic() + max_wait_sec
        while time.monotonic() < deadline:
            cookies = await self._context.cookies([url])
            if any(c["name"] == "aws-waf-token" and c["value"] for c in cookies):
                # Give challenge.js a brief moment to trigger location.reload()
                await asyncio.sleep(1.5)
                return True
            await asyncio.sleep(0.5)
        return False

    @staticmethod
    def _blocked_payload(url: str, status_code: int, warning: str) -> dict[str, Any]:
        return {
            "url": url,
            "status_code": status_code,
            "html": "",
            "user_agent": "",
            "has_aws_token": False,
            "cookie_count": 0,
            "warning": warning,
        }


def load_stealth_settings() -> dict[str, Any]:
    return {
        "headless": os.getenv("STEALTH_HEADLESS", "false").lower() == "true",
        "proxy_url": os.getenv("STICKY_PROXY_URL") or None,
        "profile_dir": os.getenv("CHROME_PROFILE_DIR", ".chrome_profile/default"),
    }
