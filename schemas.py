from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    host: str = "127.0.0.1"
    port: int = 8001
    default_crawl_delay_sec: float = 0.5
    playwright_timeout_ms: int = 25000
    min_text_density_chars: int = 200
    database_url: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    playwright_available: bool
    database_enabled: bool


class ScrapeRequest(BaseModel):
    url: HttpUrl
    max_file_size_mb: float = Field(default=5.0, gt=0.1, le=50.0)
    allow_playwright_fallback: bool = True


class ScrapeResponse(BaseModel):
    url: str
    title: str = ""
    markdown: str = ""
    links: list[str] = Field(default_factory=list)
    json_ld: list[dict[str, Any]] = Field(default_factory=list)
    content_hash: str = ""
    tier_used: Literal["T1_CURL_CFFI", "T2_PLAYWRIGHT", "NONE"] = "NONE"
    status_code: Optional[int] = None
    bytes_downloaded: int = 0
    warning: Optional[str] = None


class CrawlRequest(BaseModel):
    url: HttpUrl
    max_pages: int = Field(default=10, ge=1, le=100)
    max_data_mb: float = Field(default=20.0, gt=0.5, le=200.0)
    max_file_size_mb: float = Field(default=5.0, gt=0.1, le=50.0)
    allow_playwright_fallback: bool = True
    delay_sec: Optional[float] = Field(default=None, ge=0.0, le=10.0)


class CrawlStats(BaseModel):
    pages_requested: int
    pages_succeeded: int
    pages_failed: int
    total_bytes_downloaded: int
    stopped_reason: str


class CrawlResponse(BaseModel):
    start_url: str
    stats: CrawlStats
    pages: list[ScrapeResponse] = Field(default_factory=list)
