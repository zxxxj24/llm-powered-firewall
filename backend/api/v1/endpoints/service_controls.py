from functools import lru_cache
from pathlib import Path
from secrets import compare_digest
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.policy.service_controls import (
    acknowledge_loaded, record_directory_publication, record_handled_request, record_limited, record_restored, snapshot,
)
from backend.schemas.service_controls import (
    ControlRecovery, HandledObservation, PublishedDirectory, RateLimitHit, ServiceControlRead,
)

router = APIRouter(prefix="/internal/service-controls", include_in_schema=False)


@lru_cache(maxsize=1)
def read_service_token(path: str) -> bytes:
    token = Path(path).read_bytes().strip()
    if len(token) < 32:
        raise ValueError("The service token must contain at least 32 bytes")
    return token


def service_identity(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))],
) -> str:
    settings = get_settings()
    expected = read_service_token(settings.service_control_token_file)
    if credentials is None or not compare_digest(credentials.credentials.encode(), expected):
        raise AppError("Service credentials required", code="service_auth_required", status_code=401)
    return settings.service_control_service_id


ServiceIdentity = Annotated[str, Depends(service_identity)]


@router.post("/observations", status_code=204)
def observe(observation: HandledObservation, db: DbSession, service_id: ServiceIdentity) -> None:
    settings = get_settings()
    record_handled_request(
        db, service_id, observation, settings.service_control_ttl_seconds,
        review_mode=settings.web_review_mode,
        deterministic_limits=settings.service_deterministic_limits,
        session_resource_budget=settings.web_session_resource_budget,
    )


@router.post("/directory-publications", status_code=204)
def publish_directory(publication: PublishedDirectory, db: DbSession, service_id: ServiceIdentity) -> None:
    record_directory_publication(db, service_id, publication)


@router.get("", response_model=list[ServiceControlRead])
def list_controls(db: DbSession, service_id: ServiceIdentity):
    return snapshot(db, service_id)


@router.post("/{control_id}/loaded", status_code=204)
def loaded(control_id: UUID, db: DbSession, service_id: ServiceIdentity) -> None:
    acknowledge_loaded(db, service_id, control_id)


@router.post("/{control_id}/hit", status_code=204)
def hit(control_id: UUID, observation: RateLimitHit, db: DbSession, service_id: ServiceIdentity) -> None:
    record_limited(db, service_id, control_id, observation)


@router.post("/{control_id}/restored", status_code=204)
def restored(control_id: UUID, observation: ControlRecovery, db: DbSession, service_id: ServiceIdentity) -> None:
    record_restored(db, service_id, control_id, observation)
