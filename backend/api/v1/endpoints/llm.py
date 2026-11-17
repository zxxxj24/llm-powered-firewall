"""Internal LLM verdict intake endpoint.

Thin HTTP wrapper around :func:`backend.policy.llm_intake.submit_llm_verdict`,
which is the single authorisation path shared with the LLM worker:

    verdict -> policy centre -> pending -> validated -> [approved] -> executor

It never calls an executor.  A verdict alone proves nothing; only an ``applied``
enforcement plus an independent target-side observation proves a block.
"""

from __future__ import annotations

from fastapi import APIRouter

from backend.api.deps import DbSession
from backend.policy.llm_intake import submit_llm_verdict
from backend.schemas.llm import LLMVerdictCreate, LLMVerdictRead

router = APIRouter(prefix="/internal/llm", tags=["llm"])


@router.post(
    "/verdicts",
    response_model=LLMVerdictRead,
    status_code=201,
    summary="Submit an LLM verdict for policy-centre consideration",
)
def submit_verdict(payload: LLMVerdictCreate, db: DbSession) -> LLMVerdictRead:
    return submit_llm_verdict(db, payload)
