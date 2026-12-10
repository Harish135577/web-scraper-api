# Web Scraper API Microservice

Zero-cost, self-hosted web scraping microservice built for Apple Silicon (macOS ARM64) to feed clean Markdown and structured metadata into downstream RAG pipelines.

## Architecture

1. **Tier 1 (`curl_cffi`):** Fast async HTTP client with Chrome TLS impersonation for static HTML, JSON/XML/Markdown, and basic bot checks.
2. **Tier 2 (`Playwright` ARM64 Chromium):** Automatic fallback when Tier 1 encounters solvable JS/WAF challenges (`HTTP 202` / `x-amzn-waf-action: challenge`) or low text density (`< 200` chars).
3. **Normalization:** `trafilatura` converts HTML into clean Markdown (preserving tables), `BeautifulSoup (lxml)` extracts title, same-domain links, and JSON-LD, and SHA-256 computes `content_hash` for deduplication.
4. **Storage:** Stateless JSON responses by default; optional async PostgreSQL/Supabase upsert persistence when `DATABASE_URL` is configured in `.env`.

## Run Locally

```bash
source .venv/bin/activate
uvicorn main:app --host 127.0.0.1 --port 8001
uvicorn main:app --host 127.0.0.1 --port 8001
