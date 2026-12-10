import asyncio
import ipaddress
import socket
from typing import Mapping, Optional, Tuple
from urllib.parse import urlparse


NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")

BLOCKED_MEDIA_PREFIXES = (
    "audio/",
    "video/",
    "font/",
    "image/",
)

BLOCKED_EXACT_TYPES = {
    "application/octet-stream",
    "application/zip",
    "application/x-gzip",
    "application/pdf",
}


class SecurityError(Exception):
    """Raised when a URL or response violates SSRF or safety guardrails."""


def _is_forbidden_ip(ip_str: str) -> bool:
    """Return True if the IP is loopback, private, link-local, multicast, or reserved."""
    ip = ipaddress.ip_address(ip_str)

    # Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Unwrap RFC 6052 NAT64/DNS64 addresses (64:ff9b::a.b.c.d) to inspect the target IPv4
    elif isinstance(ip, ipaddress.IPv6Address) and ip in NAT64_PREFIX:
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_sync(url: str) -> str:
    """Validate URL scheme and resolve DNS to block SSRF targets."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SecurityError(f"Unsupported URL scheme: '{parsed.scheme}'")

    hostname = parsed.hostname
    if not hostname:
        raise SecurityError("URL is missing a valid hostname.")

    if hostname.lower() in ("localhost", "localhost.localdomain"):
        raise SecurityError("Blocked SSRF target: localhost is not allowed.")

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise SecurityError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not addr_info:
        raise SecurityError(f"No IP addresses resolved for '{hostname}'.")

    for entry in addr_info:
        ip_str = entry[4][0]
        if _is_forbidden_ip(ip_str):
            raise SecurityError(f"Blocked SSRF target: '{hostname}' resolved to restricted IP {ip_str}.")

    return url


async def validate_url(url: str) -> str:
    """Async wrapper for DNS resolution and SSRF validation."""
    return await asyncio.to_thread(validate_url_sync, url)


def check_content_type(content_type: Optional[str]) -> Optional[str]:
    """Return a warning message if the content type is a blocked media/binary type."""
    if not content_type:
        return None
    mime = content_type.split(";")[0].strip().lower()
    if any(mime.startswith(prefix) for prefix in BLOCKED_MEDIA_PREFIXES) or mime in BLOCKED_EXACT_TYPES:
        return f"Blocked non-text media/binary content-type: {mime}"
    return None


def check_size_budget(byte_count: int, max_file_size_mb: float) -> Optional[str]:
    """Return a warning message if byte_count exceeds max_file_size_mb."""
    max_bytes = int(max_file_size_mb * 1024 * 1024)
    if byte_count > max_bytes:
        size_mb = round(byte_count / (1024 * 1024), 2)
        return f"Payload size ({size_mb} MB) exceeded max_file_size_mb limit ({max_file_size_mb} MB)."
    return None


def inspect_waf_status(
    status_code: int,
    headers: Mapping[str, str],
) -> Tuple[str, Optional[str]]:
    """
    Classify HTTP status and WAF headers into one of three actions:
      - "ok"        : proceed normally
      - "escalate"  : solvable JS challenge (hand off to Tier 2 Playwright)
      - "block"     : hard block / rate limit (stop immediately, no retry)
    """
    normalized_headers = {k.lower(): v.lower() for k, v in headers.items()}
    waf_action = normalized_headers.get("x-amzn-waf-action", "")

    if status_code == 429:
        return "block", "HTTP 429 Too Many Requests: Rate limited by target server."

    if "captcha" in waf_action:
        return "block", f"AWS WAF CAPTCHA required (x-amzn-waf-action: {waf_action})."

    if status_code == 202 or "challenge" in waf_action:
        return "escalate", f"WAF JS challenge detected (status={status_code}, x-amzn-waf-action={waf_action or 'none'})."

    if status_code == 403:
        return "block", "HTTP 403 Forbidden: Access denied by target firewall/WAF."

    return "ok", None
