"""Application settings loaded from environment variables / .env.

No credentials are hard-coded: DATABASE_URL is required and must be supplied by
the environment (Docker Compose, local shell, or the test harness).
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "LLM-Intelligent-Firewall"
    app_version: str = "0.3.0"
    environment: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    # Required: postgresql+psycopg://user:password@host:port/dbname
    database_url: str = Field(..., description="SQLAlchemy database URL")
    sql_echo: bool = False

    # Comma-separated list, e.g. "http://localhost:5173,http://localhost:8080"
    cors_origins: str = "http://localhost:5173,http://localhost:8080"

    log_level: str = "INFO"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000

    # Phase-2 detection engines.  The backend talks HTTP to pinned engine
    # containers; it never receives a Docker socket or a host path.
    data_root: str = "/data"
    sample_dir: str = "/data/test_samples"
    suricata_url: str = "http://suricata:8090"
    zeek_url: str = "http://zeek:8090"
    coraza_url: str = "http://coraza:8080"
    coraza_audit_log: str = "/data/raw/coraza/audit.log"
    coraza_version: str = "4.25.2"
    # Comma-separated CIDRs of proxies allowed to supply X-Forwarded-For.
    # Empty means never trust a forwarded client IP.
    coraza_trusted_proxies: str = ""
    engine_timeout_seconds: float = 300.0
    detection_enabled: bool = True

    # Phase-3 policy safety defaults.  These are deliberately conservative:
    # block decisions require a non-empty reason, a bounded TTL and are refused
    # for every network in this whitelist.
    #
    # The default protects loopback, because blocking 127.0.0.0/8 or ::1 can only
    # break the platform's own management path and is never a legitimate dynamic
    # block.  Deployments should add their management networks.  An empty value is
    # still accepted but protects nothing; the API logs a warning at startup.
    policy_whitelist: str = "127.0.0.0/8,::1/128"
    policy_default_ttl_seconds: int = 300
    policy_max_ttl_seconds: int = 86400
    policy_min_ttl_seconds: int = 30

    # Low-confidence LLM review.  Disabled by default: no key, no network call.
    # Only events routed to `llm_review` are queued; normal telemetry never is.
    llm_enabled: bool = False
    # disabled | stub | openai.  "stub" selects the explicitly-labelled test
    # double in backend/llm/stub.py and never performs inference.
    llm_provider: str = "disabled"
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = ""
    llm_prompt_version: str = "policy-v1"
    llm_timeout_seconds: float = 30.0

    @field_validator("log_level")
    @classmethod
    def _normalize_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
            raise ValueError("LOG_LEVEL must be CRITICAL/ERROR/WARNING/INFO/DEBUG")
        return level

    @field_validator("environment")
    @classmethod
    def _normalize_environment(cls, value: str) -> str:
        return value.strip().lower()

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
