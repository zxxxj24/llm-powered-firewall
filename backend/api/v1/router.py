from fastapi import APIRouter

from backend.api.v1.endpoints import (
    analysis,
    detection,
    events,
    health,
    llm,
    policies,
    stats,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(events.router)
api_router.include_router(stats.router)
api_router.include_router(detection.router)
api_router.include_router(policies.router)
api_router.include_router(analysis.router)
api_router.include_router(llm.router)
