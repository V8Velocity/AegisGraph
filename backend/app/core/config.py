"""Application settings loaded from environment variables with ₹0-cost safe defaults."""

from functools import lru_cache
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for AegisGraph Phase 1."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "AegisGraph"
    app_env: str = "development"
    app_debug: bool = True
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Database & Cache
    database_url: str = (
        "postgresql+asyncpg://aegisgraph:aegisgraph_dev_password@postgres:5432/aegisgraph"
    )
    redis_url: str = "redis://redis:6379/0"

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_async_database_url(cls, value: str) -> str:
        """Auto-convert Render/Heroku `postgres://` or `postgresql://` URLs to asyncpg."""
        if not isinstance(value, str):
            return value
        url = value.strip()
        if url.startswith("postgres://"):
            return "postgresql+asyncpg://" + url[len("postgres://") :]
        if url.startswith("postgresql://"):
            return "postgresql+asyncpg://" + url[len("postgresql://") :]
        return url

    # Mandatory Banking Safety Guardrails
    allowed_targets: str = (
        "demo-bank.sandbox.local,*.demo-bank.sandbox.local,"
        "aubank.in,*.aubank.in,aubank.co.in,*.aubank.co.in,"
        "example.com,*.example.com"
    )
    enforce_global_allowlist: bool = True
    block_private_ips: bool = True

    # Passive-First Rate Limiting & Polite OSINT Controls
    rate_limit_requests_per_second: float = Field(default=1.0, gt=0.0)
    rate_limit_burst: int = Field(default=3, ge=1)
    http_timeout_seconds: float = Field(default=8.0, gt=0.5)
    dns_timeout_seconds: float = Field(default=5.0, gt=0.5)
    ct_timeout_seconds: float = Field(default=15.0, gt=1.0)
    max_hosts_per_scan: int = Field(default=100, ge=1)
    user_agent: str = (
        "AegisGraph-EASM/1.0 (+https://aegisgraph.local; Authorized-Passive-Security-Discovery)"
    )

    # Discovery Collectors
    crt_sh_base_url: str = "https://crt.sh"
    enable_http_probe: bool = True
    enable_tls_probe: bool = True
    default_scan_mode: str = "snapshot_replay"

    # Phase 3: Threat Intelligence Feeds & Two-Stage AI CVE Judge
    nvd_api_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""
    epss_api_base_url: str = "https://api.first.org/data/v1/epss"
    cisa_kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    threat_feed_cache_ttl_seconds: int = Field(default=86400, ge=60)
    ai_judge_provider: str = "auto"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"

    # Phase 4: Attack Surface Graph, Drift Monitoring & Scheduler
    graph_backend: str = "networkx"
    neo4j_uri: str = ""
    neo4j_user: str = ""
    neo4j_password: str = ""
    cert_expiry_warning_days: int = Field(default=30, ge=1)
    drift_scheduler_enabled: bool = False
    drift_scheduler_interval_minutes: int = Field(default=60, ge=1)

    @property
    def allowed_targets_list(self) -> List[str]:
        """Parse comma-separated ALLOWED_TARGETS into a clean normalized list."""
        return [
            item.strip().lower()
            for item in self.allowed_targets.split(",")
            if item.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
