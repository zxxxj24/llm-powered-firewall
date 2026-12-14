from fastapi import APIRouter

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.policy.protected_services import read_service_profile
from backend.schemas.protected_services import ProtectedServiceRead

router = APIRouter(prefix="/protected-services", tags=["protected-services"])


@router.get("", response_model=ProtectedServiceRead)
def get_protected_service(db: DbSession) -> ProtectedServiceRead:
    service_id = get_settings().service_control_service_id
    if not service_id:
        raise AppError("No protected service is configured", code="protected_service_unconfigured", status_code=404)
    return read_service_profile(db, service_id)
