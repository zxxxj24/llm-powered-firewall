from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.logging import get_logger
from backend.schemas.health import HealthResponse, ReadyResponse

logger = get_logger(__name__)
router = APIRouter(tags=["health"])
settings = get_settings()


@router.get("/health", response_model=HealthResponse, summary="Backend liveness")
def health(request: Request) -> HealthResponse:
    started_at = getattr(request.app.state, "started_at", None)
    uptime = max(0.0, time.monotonic() - started_at) if started_at else 0.0
    return HealthResponse(
        status="ok",
        service=f"{settings.app_name} API",
        version=settings.app_version,
        environment=settings.environment,
        timestamp=datetime.now(timezone.utc),
        uptime_seconds=round(uptime, 3),
    )


@router.get(
    "/ready",
    response_model=ReadyResponse,
    summary="Readiness including database connectivity",
    responses={503: {"description": "Database is not reachable"}},
)
def ready(db: DbSession):
    now = datetime.now(timezone.utc)
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        logger.exception("Readiness check failed: database unreachable")
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "database": "disconnected",
                "timestamp": now.isoformat(),
                "detail": "Database connection failed",
            },
        )
    return ReadyResponse(status="ready", database="connected", timestamp=now)
