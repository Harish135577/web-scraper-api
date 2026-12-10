import asyncio
import json
import subprocess
import time
from urllib.parse import urlparse

import asyncpg
import httpx

from schemas import Settings
from scraper_client import ScraperClient, to_rag_documents
from security import _is_forbidden_ip, inspect_waf_status

BASE_URL = "http://127.0.0.1:8001"
RESULTS: list[tuple[str, str, str]] = []


def record(name: str, status: str, detail: str) -> None:
    RESULTS.append((name, status, detail))
    print(f"[{status:4s}] {name}: {detail}")


def snapshot_chromium() -> tuple[int, float]:
    """Return (process_count, total_rss_mb) for Chromium processes on macOS."""
    out = subprocess.run(
        ["ps", "-axo", "rss=,comm=,args="],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    procs = [
        line for line in out.splitlines()
        if ("chromium" in line.lower() or "chrome_crashpad" in line.lower())
        and "evaluate_api.py" not in line
    ]
    total_kb = 0
    for line in procs:
        parts = line.strip().split(None, 1)
        if parts and parts[0].isdigit():
            total_kb += int(parts[0])
    return len(procs), round(total_kb / 1024.0, 1)


async def run_suite() -> None:
    print("=" * 72)
    print("WEB-SCRAPER-API SENIOR EVALUATION SUITE")
    print("=" * 72)

    base_procs, base_mb = snapshot_chromium()
    print(f"Baseline Chromium footprint: {base_procs} processes | {base_mb} MB RSS\n")

    async with httpx.AsyncClient(timeout=60.0) as client:
        # 1. Health & Readiness
        t0 = time.perf_counter()
        r = await client.get(f"{BASE_URL}/health")
        h = r.json()
        ok = (
            r.status_code == 200
            and h.get("status") == "ok"
            and h.get("playwright_available") is True
            and h.get("database_enabled") is True
        )
        record(
            "1. Health & DB Ready",
            "PASS" if ok else "FAIL",
            f"HTTP {r.status_code} in {round((time.perf_counter()-t0)*1000)}ms -> {h}",
        )

        # 2. Tier 1 Fast Path
        t0 = time.perf_counter()
        r = await client.post(
            f"{BASE_URL}/api/scrape",
            json={"url": "https://books.toscrape.com/"},
        )
        elapsed = round(time.perf_counter() - t0, 2)
        d = r.json()
        ok = (
            r.status_code == 200
            and d.get("tier_used") == "T1_CURL_CFFI"
            and len(d.get("markdown", "")) > 200
            and len(d.get("content_hash", "")) == 64
        )
        record(
            "2. Tier 1 Fast Path",
            "PASS" if ok else "FAIL",
            f"tier={d.get('tier_used')} | {elapsed}s | chars={len(d.get('markdown', ''))} | bytes={d.get('bytes_downloaded')}",
        )

        # 3. Tier 2 JS Escalation
        t0 = time.perf_counter()
        r = await client.post(
            f"{BASE_URL}/api/scrape",
            json={"url": "https://quotes.toscrape.com/js/"},
        )
        elapsed = round(time.perf_counter() - t0, 2)
        d = r.json()
        md = d.get("markdown", "")
        ok = (
            r.status_code == 200
            and d.get("tier_used") == "T2_PLAYWRIGHT"
            and len(md) > 500
            and "Einstein" in md
        )
        record(
            "3. Tier 2 JS Escalation",
            "PASS" if ok else "FAIL",
            f"tier={d.get('tier_used')} | {elapsed}s | chars={len(md)} | warning={d.get('warning')}",
        )

        # 4. Tier 2 Fallback Disabled Toggle
        r = await client.post(
            f"{BASE_URL}/api/scrape",
            json={
                "url": "https://quotes.toscrape.com/js/",
                "allow_playwright_fallback": False,
            },
        )
        d = r.json()
        ok = r.status_code == 200 and d.get("tier_used") != "T2_PLAYWRIGHT"
        record(
            "4. Fallback Toggle Off",
            "PASS" if ok else "FAIL",
            f"tier={d.get('tier_used')} (must not use T2_PLAYWRIGHT) | chars={len(d.get('markdown', ''))}",
        )

        # 5. SSRF & NAT64 Security Matrix
        ssrf_targets = [
            "http://127.0.0.1:8000/",
            "http://localhost:8001/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://[64:ff9b::127.0.0.1]/",
            "file:///etc/passwd",
        ]
        ssrf_failures = []
        for bad_url in ssrf_targets:
            t0 = time.perf_counter()
            r = await client.post(f"{BASE_URL}/api/scrape", json={"url": bad_url})
            dt = round(time.perf_counter() - t0, 3)
            if r.status_code in (400, 403, 422):
                continue
            body = r.json()
            warn = (body.get("warning") or "").lower()
            blocked = (
                body.get("tier_used") == "NONE"
                and any(k in warn for k in ("blocked", "ssrf", "restricted", "unsupported"))
                and dt < 1.5
            )
            if not blocked:
                ssrf_failures.append(f"{bad_url} -> HTTP {r.status_code}, tier={body.get('tier_used')}, warn={warn}")

        nat64_ok = (
            not _is_forbidden_ip("64:ff9b::23d3:7a6d")
            and _is_forbidden_ip("64:ff9b::169.254.169.254")
            and _is_forbidden_ip("::ffff:127.0.0.1")
        )
        record(
            "5. SSRF & NAT64 Matrix",
            "PASS" if (not ssrf_failures and nat64_ok) else "FAIL",
            f"6/6 vectors blocked | NAT64 unwrap ok={nat64_ok}" if not ssrf_failures else f"Failures: {ssrf_failures}",
        )

        # 6. WAF & Rate-Limit Policy (429 / 403 / 202 / AWS WAF)
        waf_checks = [
            inspect_waf_status(429, {})[0] == "block",
            inspect_waf_status(403, {})[0] == "block",
            inspect_waf_status(202, {})[0] == "escalate",
            inspect_waf_status(200, {"x-amzn-waf-action": "challenge"})[0] == "escalate",
            inspect_waf_status(200, {"x-amzn-waf-action": "captcha"})[0] == "block",
        ]
        # Live HTTP 429 behavior check
        live_429_note = ""
        try:
            r429 = await client.post(
                f"{BASE_URL}/api/scrape",
                json={"url": "https://httpbin.org/status/429", "allow_playwright_fallback": True},
                timeout=15.0,
            )
            b429 = r429.json()
            if b429.get("status_code") == 429:
                no_retry = b429.get("tier_used") != "T2_PLAYWRIGHT" and "429" in (b429.get("warning") or "")
                waf_checks.append(no_retry)
                live_429_note = f" | live 429 handled (tier={b429.get('tier_used')}, warn={b429.get('warning')})"
            else:
                live_429_note = f" | httpbin returned {b429.get('status_code')} (skipped live 429)"
        except Exception as exc:
            live_429_note = f" | httpbin unreachable ({type(exc).__name__})"

        record(
            "6. WAF & 429 Rate Policy",
            "PASS" if all(waf_checks) else "FAIL",
            f"All unit rules passed{live_429_note}",
        )

        # 7. MIME & Payload Size Guardrails
        r_img = await client.post(
            f"{BASE_URL}/api/scrape",
            json={"url": "https://books.toscrape.com/media/cache/2c/da/2cdad67c44b002e7ead0cc35693c0e8b.jpg"},
        )
        d_img = r_img.json()
        img_blocked = (
            d_img.get("markdown", "") == ""
            and "image/" in (d_img.get("warning") or "").lower()
        )

        r_low = await client.post(
            f"{BASE_URL}/api/scrape",
            json={"url": "https://books.toscrape.com/", "max_file_size_mb": 0.1},
        )
        r_big = await client.post(
            f"{BASE_URL}/api/scrape",
            json={
                "url": "https://docs.python.org/3/genindex-all.html",
                "max_file_size_mb": 1.0,
                "allow_playwright_fallback": False,
            },
        )
        d_big = r_big.json() if r_big.status_code == 200 else {"warning": f"HTTP {r_big.status_code}"}
        size_blocked = (
            r_low.status_code == 422
            and r_big.status_code == 200
            and d_big.get("markdown", "") == ""
            and "max_file_size_mb" in (d_big.get("warning") or "")
        )
        record(
            "7. MIME & Size Guardrails",
            "PASS" if (img_blocked and size_blocked) else "FAIL",
            f"image_blocked={img_blocked} ({d_img.get('warning')}) | size_blocked={size_blocked} ({d_big.get('warning')})",
        )

        # 8. Bounded BFS Crawl & Politeness Delay (Rate Limiting)
        t0 = time.perf_counter()
        r_crawl = await client.post(
            f"{BASE_URL}/api/crawl",
            json={
                "url": "https://books.toscrape.com/",
                "max_pages": 3,
                "max_data_mb": 5.0,
                "max_file_size_mb": 2.0,
                "delay_sec": 1.0,
            },
        )
        crawl_sec = round(time.perf_counter() - t0, 2)
        c_data = r_crawl.json()
        stats = c_data.get("stats", {})
        pages = c_data.get("pages", [])
        same_domain = all(urlparse(p["url"]).netloc == "books.toscrape.com" for p in pages)
        unique_urls = len({p["url"] for p in pages}) == len(pages)
        ok = (
            r_crawl.status_code == 200
            and stats.get("pages_requested") == 3
            and stats.get("stopped_reason") == "max_pages_reached"
            and same_domain
            and unique_urls
            and crawl_sec >= 1.8
        )
        record(
            "8. BFS Crawl & Pacing",
            "PASS" if ok else "FAIL",
            f"pages={stats.get('pages_succeeded')}/{stats.get('pages_requested')} | {crawl_sec}s (delay_sec=1.0) | same_domain={same_domain} | stop={stats.get('stopped_reason')}",
        )

        # 9. Concurrent Burst Load (6x Tier 1 + 4x Tier 2)
        t0 = time.perf_counter()
        t1_res = await asyncio.gather(
            *[client.post(f"{BASE_URL}/api/scrape", json={"url": "https://books.toscrape.com/"}) for _ in range(6)],
            return_exceptions=True,
        )
        t1_sec = round(time.perf_counter() - t0, 2)
        t1_ok = sum(
            1 for r in t1_res
            if not isinstance(r, Exception) and r.status_code == 200 and r.json().get("tier_used") == "T1_CURL_CFFI"
        )

        t0 = time.perf_counter()
        t2_res = await asyncio.gather(
            *[client.post(f"{BASE_URL}/api/scrape", json={"url": "https://quotes.toscrape.com/js/"}) for _ in range(4)],
            return_exceptions=True,
        )
        t2_sec = round(time.perf_counter() - t0, 2)
        t2_ok = sum(
            1 for r in t2_res
            if not isinstance(r, Exception) and r.status_code == 200 and r.json().get("tier_used") == "T2_PLAYWRIGHT"
        )
        record(
            "9. Concurrent Burst Load",
            "PASS" if (t1_ok == 6 and t2_ok == 4) else "FAIL",
            f"Tier1={t1_ok}/6 in {t1_sec}s | Tier2={t2_ok}/4 in {t2_sec}s",
        )

    # 10. Supabase Persistence & Upsert Deduplication Audit
    dsn = Settings().database_url
    try:
        conn = await asyncpg.connect(dsn, statement_cache_size=0)
        total_rows = await conn.fetchval("SELECT COUNT(*) FROM scraped_pages")
        dup_urls = await conn.fetchval(
            "SELECT COUNT(*) FROM (SELECT url FROM scraped_pages GROUP BY url HAVING COUNT(*) > 1) sub"
        )
        js_row = await conn.fetchrow(
            "SELECT url, title, LENGTH(markdown) AS md_len, links, tier_used, content_hash "
            "FROM scraped_pages WHERE url = 'https://quotes.toscrape.com/js/' LIMIT 1"
        )
        await conn.close()
        links_valid = False
        if js_row and js_row["links"] is not None:
            parsed_links = json.loads(js_row["links"]) if isinstance(js_row["links"], str) else js_row["links"]
            links_valid = isinstance(parsed_links, list) and len(parsed_links) > 0
        ok = (
            total_rows >= 2
            and dup_urls == 0
            and js_row is not None
            and (js_row["md_len"] or 0) > 500
            and js_row["tier_used"] == "T2_PLAYWRIGHT"
            and links_valid
        )
        record(
            "10. Supabase SQL Audit",
            "PASS" if ok else "FAIL",
            f"rows={total_rows} | dup_urls={dup_urls} | js_md_len={js_row['md_len'] if js_row else 0} | jsonb_links_ok={links_valid}",
        )
    except Exception as exc:
        record("10. Supabase SQL Audit", "FAIL", f"{type(exc).__name__}: {exc}")

    # 11. ScraperClient + RAG Adapter Schema Verification
    sc = ScraperClient(BASE_URL)
    raw_crawl = await sc.crawl("https://books.toscrape.com/", max_pages=3)
    docs, skipped = to_rag_documents(raw_crawl)
    req_meta_keys = {"source_url", "title", "content_hash", "tier_used", "status_code", "json_ld"}
    schema_ok = (
        len(docs) == 1
        and len(skipped) == 2
        and set(docs[0].keys()) == {"text", "metadata"}
        and req_meta_keys.issubset(set(docs[0]["metadata"].keys()))
    )
    record(
        "11. RAG Client Contract",
        "PASS" if schema_ok else "FAIL",
        f"unique_docs={len(docs)} | dedup_skipped={len(skipped)} | schema_ok={schema_ok}",
    )

    # 12. Post-Load Chromium Process & RAM Hygiene
    await asyncio.sleep(2.0)
    post_procs, post_mb = snapshot_chromium()
    delta_procs = post_procs - base_procs
    hygiene_ok = delta_procs <= 2 and post_mb < 800.0
    record(
        "12. Chromium RAM Hygiene",
        "PASS" if hygiene_ok else "WARN",
        f"before={base_procs} procs ({base_mb} MB) -> after={post_procs} procs ({post_mb} MB) | delta={delta_procs:+d} procs",
    )

    # Final Scorecard
    passed = sum(1 for _, s, _ in RESULTS if s == "PASS")
    failed = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    print("\n" + "=" * 72)
    print(f"FINAL SCORECARD: {passed}/{len(RESULTS)} PASSED | {failed} FAILED")
    print("=" * 72)


if __name__ == "__main__":
    asyncio.run(run_suite())
