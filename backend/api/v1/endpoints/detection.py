from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Query

from backend.api.deps import DbSession
from backend.core.exceptions import AppError
from backend.detection.service import (
    create_http_task,
    create_task as create_detection_task,
    engine_statuses,
    execute_task,
    get_task,
    samples,
    task_logs,
)
from backend.schemas.detection import (
    DetectionTaskCreate,
    DetectionTaskList,
    DetectionTaskRead,
    EngineStatus,
    SampleFile,
    TaskLogsResponse,
)
from backend.models.detection_task import DetectionTask
from sqlalchemy import func, select

router = APIRouter(prefix="/detection", tags=["detection"])


@router.post("/tasks", response_model=DetectionTaskRead, status_code=202, summary="Create a detection task")
def create_task(
    payload: DetectionTaskCreate,
    db: DbSession,
    background_tasks: BackgroundTasks,
) -> DetectionTaskRead:
    if payload.input_type == "pcap":
        task = create_detection_task(db, payload)
        background_tasks.add_task(execute_task, str(task.task_id))
    else:
        task = create_http_task(db, payload, background_tasks)
    return DetectionTaskRead.model_validate(task)


@router.get("/tasks", response_model=DetectionTaskList, summary="List detection tasks")
def list_tasks(
    db: DbSession,
    engine: str | None = Query(default=None, max_length=16),
    status: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> DetectionTaskList:
    filters = []
    if engine:
        filters.append(DetectionTask.engine == engine)
    if status:
        filters.append(DetectionTask.status == status)
    total = db.scalar(select(func.count()).select_from(DetectionTask).where(*filters)) or 0
    rows = db.scalars(
        select(DetectionTask)
        .where(*filters)
        .order_by(DetectionTask.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return DetectionTaskList(
        items=[DetectionTaskRead.model_validate(row) for row in rows],
        total=total,
    )


@router.get("/tasks/{task_id}", response_model=DetectionTaskRead, summary="Get a detection task")
def get_task_detail(task_id: str, db: DbSession) -> DetectionTaskRead:
    return DetectionTaskRead.model_validate(get_task(db, task_id))


@router.get(
    "/tasks/{task_id}/logs",
    response_model=TaskLogsResponse,
    summary="Read a bounded slice of a task's raw log",
)
def get_task_logs(
    task_id: str,
    db: DbSession,
    file: str | None = Query(default=None, max_length=64),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=65536, ge=1, le=262144),
) -> TaskLogsResponse:
    return task_logs(db, task_id, file, offset, limit)


@router.get("/engines", response_model=list[EngineStatus], summary="Engine health and versions")
def list_engines() -> list[EngineStatus]:
    return engine_statuses()


@router.get("/engines/{engine}", response_model=EngineStatus, summary="One engine status")
def get_engine(engine: str) -> EngineStatus:
    if engine not in {"suricata", "zeek", "coraza"}:
        raise AppError("Unknown engine", status_code=404, code="engine_not_found")
    for item in engine_statuses():
        if item.engine == engine:
            return item
    raise AppError("Unknown engine", status_code=404, code="engine_not_found")


@router.get("/samples", response_model=list[SampleFile], summary="List controlled PCAP samples")
def list_samples() -> list[SampleFile]:
    return [SampleFile.model_validate(item) for item in samples()]
