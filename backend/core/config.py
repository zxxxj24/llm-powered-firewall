"""Application settings loaded from environment variables / .env.

No credentials are hard-coded: DATABASE_URL is required and must be supplied by
the environment (Docker Compose, local shell, or the test harness).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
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
    # The Web Compose release selects shadow. Historical gateway scripts use legacy.
    firewall_mode: Literal["legacy", "shadow", "soft_actions"] = "legacy"
    service_control_service_id: str = Field(default="", max_length=64)
    service_control_token_file: str = ""
    service_control_ttl_seconds: int = Field(default=600, ge=5, le=600)
    service_deterministic_limits: bool = True
    # Per-session resource budget reported by the target application. Zero
    # disables the budget override.
    web_session_resource_budget: int = Field(default=0, ge=0, le=1_000_000_000)
    web_review_mode: Literal["off", "shadow", "enforce"] = "off"
    web_review_provider: Literal["stub", "threshold", "deepseek", "openai"] = "stub"
    web_review_model: str = ""
    web_review_base_url: str = ""
    web_review_api_key: SecretStr = SecretStr("")
    web_review_openai_reasoning_effort: Literal["", "none"] = ""
    web_review_model_timeout: float = Field(default=4, gt=0, le=4)
    # Load the provider model before a review job needs it. This is kept
    # outside the per-job deadline because a local model can take much longer
    # than four seconds to load on its first request.
    web_review_warmup_enabled: bool = True
    web_review_warmup_timeout_seconds: float = Field(default=30, gt=0, le=300)
    web_review_warmup_interval_seconds: int = Field(default=240, ge=30, le=3600)
    web_review_warmup_keep_alive: str = Field(default="", max_length=16)
    # Optional file used by a container healthcheck to wait for warm-up before
    # dependent services start creating review work.
    web_review_ready_file: str = Field(default="", max_length=256)
    web_review_stub_delay: float = Field(default=1.5, ge=0, le=10)
    # Risk-gated review alerting and operator-created narrow exceptions.
    web_review_min_risk: int = Field(default=50, ge=0, le=100)
    web_exception_ttl_seconds: int = Field(default=3600, ge=60, le=86400)

    # Phase-2 detection engines.  The backend talks HTTP to pinned engine
    # containers; it never receives a Docker socket or a host path.
    data_root: str = "/data"
    sample_dir: str = "/data/test_samples"
    suricata_url: str = "http://suricata:8090"
    zeek_url: str = "http://zeek:8090"
    coraza_url: str = "http://coraza:8080"
    coraza_audit_log: str = "/data/raw/coraza/audit.log"
    web_ingress_log: str = ""
    web_audit_lab_targets: bool = False
    web_operator_audit_path: str = ""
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

    @model_validator(mode="after")
    def _check_web_mode(self) -> Settings:
        if self.firewall_mode != "legacy" and (
            self.llm_enabled or self.llm_provider.strip().lower() == "stub"
        ):
            raise ValueError("Web mode requires the legacy LLM worker to be disabled")
        if self.firewall_mode == "soft_actions" and not (
            self.service_control_service_id and self.service_control_token_file
        ):
            raise ValueError("Soft actions require a service ID and service token file")
        if self.web_review_mode != "off" and self.firewall_mode != "soft_actions":
            raise ValueError("Web review requires the service policy centre")
        return self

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
