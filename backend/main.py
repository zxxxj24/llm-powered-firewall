from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.v1.endpoints import llm, service_controls
from backend.api.v1.router import api_router
from backend.core.config import get_settings
from backend.core.exceptions import register_exception_handlers
from backend.core.logging import configure_logging, get_logger
from backend.core.middleware import RequestContextMiddleware
from backend.policy.service import whitelist_networks

settings = get_settings()
configure_logging(settings.log_level)
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.started_at = time.monotonic()
    logger.info(
        "Starting %s v%s (environment=%s, firewall_mode=%s)",
        settings.app_name,
        settings.app_version,
        settings.environment,
        settings.firewall_mode,
    )
    if not whitelist_networks():
        logger.warning(
            "POLICY_WHITELIST is empty: no address is protected from dynamic blocking"
        )
    if settings.firewall_mode == "soft_actions":
        service_controls.read_service_token(settings.service_control_token_file)
    yield
    logger.info("Stopping %s", settings.app_name)


def create_app() -> FastAPI:
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        description=(
            "LLM-Intelligent-Firewall management API. It exposes health, readiness, "
            "real database statistics, paginated security events, offline detection "
            "tasks, realtime event provenance and the Phase-3 policy/enforcement "
            "audit. The transparent AF_PACKET IPS data plane and its Suricata dataset "
            "executor run as host processes under gateway/."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.api_v1_prefix)
    if settings.firewall_mode == "legacy":
        app.include_router(llm.router, prefix=settings.api_v1_prefix)
    elif settings.firewall_mode == "soft_actions":
        app.include_router(service_controls.router, prefix=settings.api_v1_prefix)

    @app.get("/", include_in_schema=False)
    def root() -> dict[str, str]:
        return {
            "name": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs",
            "api": settings.api_v1_prefix,
            "health": f"{settings.api_v1_prefix}/health",
            "detection": f"{settings.api_v1_prefix}/detection/engines",
        }

    return app


app = create_app()

if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(
        "backend.main:app",
        host=settings.backend_host,
        port=settings.backend_port,
        reload=settings.debug,
    )
