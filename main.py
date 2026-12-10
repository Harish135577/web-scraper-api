from contextlib import asynccontextmanager
import logging
from fastapi import FastAPI, Request
import uvicorn

from schemas import (
    CrawlRequest,
    CrawlResponse,
    HealthResponse,
    ScrapeRequest,
    ScrapeResponse,
    Settings,
)
from scraper import ScraperEngine
from storage import StorageManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)

settings = Settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    storage = StorageManager(settings.database_url)
    await storage.connect()

    scraper = ScraperEngine(settings=settings, storage=storage)
    await scraper.start()

    app.state.storage = storage
    app.state.scraper = scraper
    try:
        yield
    finally:
        await scraper.close()
        await storage.close()


app = FastAPI(
    title="Web Scraper API Microservice",
    description="Zero-cost, self-hosted Tier 1 (curl_cffi) + Tier 2 (Playwright) extraction service for RAG ingestion.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    scraper: ScraperEngine = request.app.state.scraper
    storage: StorageManager = request.app.state.storage
    return HealthResponse(
        status="ok",
        playwright_available=scraper.playwright_available,
        database_enabled=storage.enabled,
    )


@app.post("/api/scrape", response_model=ScrapeResponse)
async def scrape_endpoint(payload: ScrapeRequest, request: Request) -> ScrapeResponse:
    scraper: ScraperEngine = request.app.state.scraper
    return await scraper.scrape_url(
        url=str(payload.url),
        max_file_size_mb=payload.max_file_size_mb,
        allow_playwright_fallback=payload.allow_playwright_fallback,
    )


@app.post("/api/crawl", response_model=CrawlResponse)
async def crawl_endpoint(payload: CrawlRequest, request: Request) -> CrawlResponse:
    scraper: ScraperEngine = request.app.state.scraper
    return await scraper.crawl(payload)


if __name__ == "__main__":
    uvicorn.run("main:app", host=settings.host, port=settings.port, reload=False)
