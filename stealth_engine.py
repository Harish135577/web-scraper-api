import asyncio
import logging
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from patchright.async_api import BrowserContext, Page, Playwright, async_playwright

from waf_session import WafSessionStore, parse_playwright_proxy

logger = logging.getLogger("stealth_engine")

CF_CHALLENGE_TITLES = (
    "just a moment",
    "attention required",
    "one more step",
    "checking your browser",
)

CF_HARD_BLOCK_MARKERS = (
    "sorry, you have been blocked",
    "error 1020",
    "access denied |",
)


class StealthBrowserEngine:
    """
    Patchright-backed real Chrome engine designed to clear both AWS WAF
    and Cloudflare challenges, then export domain cookies (aws-waf-token,
    cf_clearance) back to Tier 1 curl_cffi.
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
        Navigate to URL using real Chrome, wait out AWS WAF and Cloudflare
        challenges, cache resulting cookies + User-Agent, and return HTML.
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
            cf_mitigated = headers.get("cf-mitigated", "").lower() == "challenge"

            is_cf_challenge = cf_mitigated
            is_cf_hard_block = False
            if not is_cf_challenge and status_code in (403, 503):
                is_cf_challenge, is_cf_hard_block = await self._inspect_cloudflare_page(page)

            # Case 0: Immediate firewall block (429, Cloudflare Error 1020, or non-challenge 403)
            if is_cf_hard_block:
                self.session_store.invalidate(domain, self.proxy_url)
                return self._blocked_payload(url, status_code, "Cloudflare hard block (Access Denied / Error 1020).")

            if status_code == 429 or (
                status_code == 403
                and waf_action not in ("challenge", "captcha")
                and not is_cf_challenge
            ):
                self.session_store.invalidate(domain, self.proxy_url)
                return self._blocked_payload(url, status_code, f"HTTP {status_code} returned by target firewall.")

            # Case 1: AWS WAF CAPTCHA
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
                    return self._blocked_payload(
                        url,
                        status_code,
                        "AWS WAF CAPTCHA required (set STEALTH_HEADLESS=false & MANUAL_CAPTCHA_WAIT_SEC > 0 or wire a solver API).",
                    )

            # Case 2: AWS WAF JS Challenge (HTTP 202 or x-amzn-waf-action: challenge)
            elif status_code == 202 or waf_action == "challenge":
                logger.info("AWS WAF JS challenge detected on %s (status=%s). Waiting for aws-waf-token...", url, status_code)
                nav_statuses = []
                page.on(
                    "response",
                    lambda resp: nav_statuses.append(resp.status)
                    if resp.request.is_navigation_request()
                    else None,
                )
                cleared = await self._wait_for_aws_token(url, challenge_wait_sec)
                if not cleared:
                    return self._blocked_payload(url, status_code, "AWS WAF JS challenge did not mint aws-waf-token within timeout.")

                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    await page.wait_for_timeout(1500)
                status_code = nav_statuses[-1] if nav_statuses else 200

            # Case 3: Cloudflare Managed / JS / Turnstile Challenge
            elif is_cf_challenge:
                wait_budget = max(challenge_wait_sec, manual_captcha_wait_sec) if not self.headless else challenge_wait_sec
                logger.info("Cloudflare challenge detected on %s (status=%s). Waiting up to %.0fs...", url, status_code, wait_budget)
                nav_statuses = []
                page.on(
                    "response",
                    lambda resp: nav_statuses.append(resp.status)
                    if resp.request.is_navigation_request()
                    else None,
                )
                cf_state, cf_err = await self._wait_for_cloudflare_clearance(page, url, wait_budget)
                if cf_state != "cleared":
                    self.session_store.invalidate(domain, self.proxy_url)
                    return self._blocked_payload(url, status_code, cf_err or "Cloudflare challenge did not clear within timeout.")

                try:
                    await page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:
                    await page.wait_for_timeout(1500)
                status_code = nav_statuses[-1] if nav_statuses else 200

            # Case 4: Standard JS-rendered page settle
            else:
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
                "has_cf_clearance": "cf_clearance" in cookie_map,
                "cookie_count": len(cookie_map),
                "warning": None,
            }
        finally:
            await page.close()

    async def _inspect_cloudflare_page(self, page: Page) -> tuple[bool, bool]:
        """Return (is_cf_challenge, is_cf_hard_block) safely across redirects."""
        try:
            title = (await page.title()).strip().lower()
            signals = await page.evaluate(
                """() => {
                    const bodyText = (document.body?.innerText || "").toLowerCase().slice(0, 1500);
                    const hasChallengeDom = Boolean(
                        window._cf_chl_opt ||
                        document.querySelector('#challenge-running, #challenge-stage, #turnstile-wrapper, form#challenge-form, iframe[src*="challenges.cloudflare.com"]')
                    );
                    return { bodyText, hasChallengeDom };
                }"""
            )
        except Exception:
            # Mid-navigation context reset usually means challenge redirect is actively running
            return True, False

        body_text = signals.get("bodyText", "")
        has_dom = bool(signals.get("hasChallengeDom", False))

        if any(m in body_text or m in title for m in CF_HARD_BLOCK_MARKERS) and not has_dom:
            return False, True

        is_challenge = has_dom or any(t in title for t in CF_CHALLENGE_TITLES)
        return is_challenge, False

    async def _wait_for_cloudflare_clearance(
        self,
        page: Page,
        url: str,
        max_wait_sec: float,
    ) -> tuple[str, str | None]:
        """Poll until Cloudflare challenge clears (automatically or via Turnstile click)."""
        assert self._context is not None
        deadline = time.monotonic() + max_wait_sec

        while time.monotonic() < deadline:
            is_challenge, is_hard_block = await self._inspect_cloudflare_page(page)
            if is_hard_block:
                return "blocked", "Cloudflare hard block (Access Denied / Error 1020)."

            if not is_challenge:
                # Confirm clearance stays stable after any immediate JS redirect
                await asyncio.sleep(1.0)
                still_challenge, still_blocked = await self._inspect_cloudflare_page(page)
                if still_blocked:
                    return "blocked", "Cloudflare hard block after redirect."
                if not still_challenge:
                    cookies = await self._context.cookies([url])
                    has_cf = any(c["name"] == "cf_clearance" and c["value"] for c in cookies)
                    logger.info("Cloudflare challenge cleared on %s (cf_clearance=%s)", url, has_cf)
                    return "cleared", None

            await asyncio.sleep(0.5)

        return "timeout", "Cloudflare challenge/Turnstile timed out before clearing."

    async def _wait_for_aws_token(self, url: str, max_wait_sec: float) -> bool:
        assert self._context is not None
        deadline = time.monotonic() + max_wait_sec
        while time.monotonic() < deadline:
            cookies = await self._context.cookies([url])
            if any(c["name"] == "aws-waf-token" and c["value"] for c in cookies):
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
            "has_cf_clearance": False,
            "cookie_count": 0,
            "warning": warning,
        }


def load_stealth_settings() -> dict[str, Any]:
    return {
        "headless": os.getenv("STEALTH_HEADLESS", "false").lower() == "true",
        "proxy_url": os.getenv("STICKY_PROXY_URL") or None,
        "profile_dir": os.getenv("CHROME_PROFILE_DIR", ".chrome_profile/default"),
    }
