import asyncio
import random
import time
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass
class WafClearance:
    domain: str
    cookies: dict[str, str]
    user_agent: str
    proxy_url: str | None
    expires_at: float

    @property
    def is_valid(self) -> bool:
        return time.time() < self.expires_at and bool(self.cookies)

    @property
    def has_aws_token(self) -> bool:
        return "aws-waf-token" in self.cookies

    @property
    def has_cf_clearance(self) -> bool:
        return "cf_clearance" in self.cookies


class WafSessionStore:
    """In-memory clearance cache keyed by (domain, proxy_url) so tokens stay bound to one IP."""

    def __init__(self, default_ttl_sec: int = 1200) -> None:
        self.default_ttl_sec = default_ttl_sec
        self._store: dict[tuple[str, str], WafClearance] = {}

    @staticmethod
    def _key(domain: str, proxy_url: str | None) -> tuple[str, str]:
        return (domain.lower().strip(), (proxy_url or "direct").strip())

    def get(self, domain: str, proxy_url: str | None = None) -> WafClearance | None:
        key = self._key(domain, proxy_url)
        entry = self._store.get(key)
        if not entry:
            return None
        if not entry.is_valid:
            self._store.pop(key, None)
            return None
        return entry

    def set(
        self,
        domain: str,
        cookies: dict[str, str],
        user_agent: str,
        proxy_url: str | None = None,
        ttl_sec: int | None = None,
    ) -> WafClearance:
        entry = WafClearance(
            domain=domain.lower().strip(),
            cookies=dict(cookies),
            user_agent=user_agent,
            proxy_url=proxy_url,
            expires_at=time.time() + (ttl_sec or self.default_ttl_sec),
        )
        self._store[self._key(domain, proxy_url)] = entry
        return entry

    def invalidate(self, domain: str, proxy_url: str | None = None) -> None:
        self._store.pop(self._key(domain, proxy_url), None)


def parse_playwright_proxy(proxy_url: str | None) -> dict[str, str] | None:
    """Convert http://user:pass@host:port into Patchright's proxy dictionary format."""
    if not proxy_url:
        return None
    parsed = urlparse(proxy_url)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError(f"Invalid proxy URL: {proxy_url}")
    server = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port:
        server += f":{parsed.port}"
    cfg: dict[str, str] = {"server": server}
    if parsed.username:
        cfg["username"] = parsed.username
    if parsed.password:
        cfg["password"] = parsed.password
    return cfg


async def jitter_sleep(min_sec: float = 1.5, max_sec: float = 3.5) -> float:
    """Sleep for a randomized interval to avoid fixed-cadence bot velocity triggers."""
    delay = round(random.uniform(min_sec, max_sec), 2)
    await asyncio.sleep(delay)
    return delay
