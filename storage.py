import json
import logging
from typing import Optional
import asyncpg

from schemas import ScrapeResponse

logger = logging.getLogger(__name__)

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scraped_pages (
    id BIGSERIAL PRIMARY KEY,
    url TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    markdown TEXT NOT NULL DEFAULT '',
    links JSONB NOT NULL DEFAULT '[]'::jsonb,
    json_ld JSONB NOT NULL DEFAULT '[]'::jsonb,
    content_hash TEXT NOT NULL DEFAULT '',
    tier_used TEXT NOT NULL DEFAULT 'NONE',
    status_code INTEGER,
    bytes_downloaded INTEGER NOT NULL DEFAULT 0,
    warning TEXT,
    scraped_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""

UPSERT_PAGE_SQL = """
INSERT INTO scraped_pages (
    url, title, markdown, links, json_ld,
    content_hash, tier_used, status_code, bytes_downloaded, warning, scraped_at
)
VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10, NOW())
ON CONFLICT (url) DO UPDATE SET
    title = EXCLUDED.title,
    markdown = EXCLUDED.markdown,
    links = EXCLUDED.links,
    json_ld = EXCLUDED.json_ld,
    content_hash = EXCLUDED.content_hash,
    tier_used = EXCLUDED.tier_used,
    status_code = EXCLUDED.status_code,
    bytes_downloaded = EXCLUDED.bytes_downloaded,
    warning = EXCLUDED.warning,
    scraped_at = NOW();
"""


class StorageManager:
    def __init__(self, database_url: str) -> None:
        self.database_url = database_url.strip()
        self.pool: Optional[asyncpg.Pool] = None

    @property
    def enabled(self) -> bool:
        return self.pool is not None

    async def connect(self) -> None:
        if not self.database_url:
            logger.info("DATABASE_URL not set. Running in stateless mode.")
            return

        try:
            # statement_cache_size=0 ensures compatibility with Supabase PgBouncer (port 6543)
            self.pool = await asyncpg.create_pool(
                dsn=self.database_url,
                min_size=1,
                max_size=5,
                statement_cache_size=0,
            )
            async with self.pool.acquire() as conn:
                await conn.execute(CREATE_TABLE_SQL)
            logger.info("Connected to PostgreSQL/Supabase and verified scraped_pages table.")
        except Exception as exc:
            logger.warning("Failed to connect to database; falling back to stateless mode: %s", exc)
            self.pool = None

    async def close(self) -> None:
        if self.pool is not None:
            await self.pool.close()
            self.pool = None

    async def save_page(self, page: ScrapeResponse) -> None:
        if not self.pool:
            return
        try:
            async with self.pool.acquire() as conn:
                await conn.execute(
                    UPSERT_PAGE_SQL,
                    page.url,
                    page.title,
                    page.markdown,
                    json.dumps(page.links),
                    json.dumps(page.json_ld),
                    page.content_hash,
                    page.tier_used,
                    page.status_code,
                    page.bytes_downloaded,
                    page.warning,
                )
        except Exception as exc:
            logger.error("Failed to persist scraped page %s: %s", page.url, exc)
