from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import BackgroundTasks
from sqlalchemy import select

from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.core.logging import get_logger
from backend.db.session import SessionLocal
from backend.detection.adapters import (
    AdapterError,
    AdapterResult,
    parse_coraza,
    parse_suricata,
    parse_zeek,
)
from backend.detection.clients import CorazaClient, EngineClient, EngineError
from backend.detection.samples import list_samples, resolve_sample
from backend.models.detection_task import DetectionTask
from backend.models.security_event import SecurityEvent
from backend.policy.analysis import queue_pending_analysis
from backend.schemas.detection import (
    DetectionTaskCreate,
    DetectionTaskRead,
    EngineStatus,
    HttpRequestSpec,
    RawLogFile,
    TaskLogsResponse,
)

logger = get_logger(__name__)

_CORAZA_LOCK = threading.Lock()
_CORAZA_FILES = {"audit.log", "runner.stdout.log", "runner.stderr.log"}
_NETWORK_FILES = {
    "eve.json",
    "fast.log",
    "stats.log",
    "suricata.log",
    "conn.log",
    "dns.log",
    "ssl.log",
    "http.log",
    "files.log",
    "packet_filter.log",
    "runner.stdout.log",
    "runner.stderr.log",
    "runner.command.json",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _client(engine: str) -> EngineClient:
    settings = get_settings()
    urls = {
        "suricata": settings.suricata_url,
        "zeek": settings.zeek_url,
    }
    if engine not in urls:
        raise AppError(f"Unsupported engine: {engine}", code="unsupported_engine")
    return EngineClient(engine, urls[engine])


def _task_read(task: DetectionTask) -> DetectionTaskRead:
    return DetectionTaskRead.model_validate(task)


def create_task(db, payload: DetectionTaskCreate) -> DetectionTask:
    if not get_settings().detection_enabled:
        raise AppError("Detection is disabled by configuration", status_code=503, code="detection_disabled")

    if payload.input_type == "pcap":
        assert payload.pcap_file is not None
        sample = resolve_sample(payload.pcap_file)
        input_reference = sample.name
        initial_metadata = {"sample": sample.name, "sample_size": sample.stat().st_size}
    else:
        assert payload.http is not None
        input_reference = f"{payload.http.method} {payload.http.path}"
        initial_metadata = {
            "request_method": payload.http.method,
            "request_path": payload.http.path,
            "query_keys": sorted(payload.http.query),
            "header_keys": sorted(payload.http.headers),
        }

    task_id = uuid4()
    task = DetectionTask(
        task_id=task_id,
        engine=payload.engine,
        input_type=payload.input_type,
        input_reference=input_reference,
        status="pending",
        raw_output_path=f"raw/{payload.engine}/{task_id}",
        parsed_event_count=0,
        alert_count=0,
        run_metadata=initial_metadata,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


def get_task(db, task_id: str) -> DetectionTask:
    try:
        parsed = UUID(task_id)
    except ValueError as exc:
        raise AppError("Invalid task id", status_code=400, code="invalid_task_id") from exc
    task = db.get(DetectionTask, parsed)
    if task is None:
        raise AppError("Detection task not found", status_code=404, code="task_not_found")
    return task


def _raw_dir(task: DetectionTask) -> Path:
    root = Path(get_settings().data_root).resolve()
    path = (root / task.raw_output_path).resolve()
    if path != root and root not in path.parents:
        raise AppError("Invalid raw output path", code="invalid_raw_path")
    return path


def _finish_failed(task_id: str, message: str, metadata: dict | None = None) -> None:
    with SessionLocal() as db:
        task = db.get(DetectionTask, UUID(task_id))
        if task is None:
            return
        task.status = "failed"
        task.finished_at = _now()
        task.error_message = message[:2000]
        if metadata is not None:
            task.run_metadata = metadata
        db.commit()


def _persist_success(
    task_id: str,
    result: AdapterResult,
    raw_dir: Path,
    engine_version: str | None,
    engine_metadata: dict,
) -> None:
    with SessionLocal() as db:
        task = db.get(DetectionTask, UUID(task_id))
        if task is None:
            return
        for event in result.events:
            event.detection_task_id = task.task_id
            if not event.collector:
                event.collector = "offline"
            if not event.raw_ref:
                raw_file = (event.raw_data or {}).get("raw_file")
                raw_index = (event.raw_data or {}).get("raw_record_index")
                if raw_file and raw_index is not None:
                    event.raw_ref = (
                        f"{task.raw_output_path}/{raw_file}#L{int(raw_index) + 1}"
                    )[:512]
        db.add_all(result.events)
        db.flush()
        queue_pending_analysis(db)
        task.status = "succeeded"
        task.finished_at = _now()
        task.engine_version = engine_version
        task.parsed_event_count = len(result.events)
        task.alert_count = result.alert_count
        task.error_message = None
        task.run_metadata = {
            **engine_metadata,
            "raw_output_path": task.raw_output_path,
            "raw_event_count": result.raw_event_count,
            "event_counts": result.event_counts,
            "parse_errors": result.parse_errors[:100],
            "raw_files": result.raw_files
            or sorted(p.name for p in raw_dir.iterdir() if p.is_file()),
        }
        db.commit()


def execute_task(task_id: str) -> None:
    """Background entrypoint.  A new session is required after the API response."""
    with SessionLocal() as db:
        task = db.get(DetectionTask, UUID(task_id))
        if task is None:
            return
        if task.status != "pending":
            return
        task.status = "running"
        task.started_at = _now()
        db.commit()
        engine = task.engine
        input_reference = task.input_reference
        raw_output_path = task.raw_output_path
        input_type = task.input_type
        initial_metadata = task.run_metadata or {}

    raw_dir = Path(get_settings().data_root).resolve() / raw_output_path
    try:
        if input_type == "pcap":
            client = _client(engine)
            engine_result = client.run(task_id, input_reference)
            raw_dir = Path(get_settings().data_root).resolve() / raw_output_path
            if engine == "suricata":
                adapter_result = parse_suricata(raw_dir, task_id)
            else:
                adapter_result = parse_zeek(raw_dir, task_id)
            metadata = {
                **initial_metadata,
                "engine_response": {
                    "returncode": engine_result.get("returncode"),
                    "duration_seconds": engine_result.get("duration_seconds"),
                    "stdout_tail": engine_result.get("stdout_tail"),
                    "stderr_tail": engine_result.get("stderr_tail"),
                },
            }
            _persist_success(task_id, adapter_result, raw_dir, engine_result.get("version"), metadata)

        elif input_type == "http":
            spec_payload = initial_metadata
            # The HTTP spec is deliberately not persisted with its body in task
            # metadata; it is reconstructed from the request payload here.
            # For this synchronous offline flow the caller creates the task and
            # the request spec is stored in a short-lived attribute below.
            raise AppError("HTTP task payload missing", code="invalid_http_task")

        else:
            raise AppError(f"Unsupported input type: {input_type}", code="unsupported_input")
    except (EngineError, AdapterError, AppError, OSError, ValueError) as exc:
        logger.warning("Detection task %s failed: %s", task_id, exc)
        _finish_failed(task_id, f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected detection task failure %s", task_id)
        _finish_failed(task_id, f"{type(exc).__name__}: {exc}")


def create_http_task(
    db,
    payload: DetectionTaskCreate,
    background_tasks: BackgroundTasks,
) -> DetectionTask:
    """Create a Coraza task with the HTTP spec kept in memory for its worker.

    The spec is passed through a module-level map keyed by task id rather than
    copied into task metadata (which would persist cookies/body unnecessarily).
    """
    task = create_task(db, payload)
    _HTTP_SPECS[str(task.task_id)] = payload.http  # type: ignore[assignment]
    background_tasks.add_task(execute_http_task, str(task.task_id))
    return task


_HTTP_SPECS: dict[str, HttpRequestSpec | None] = {}


def execute_http_task(task_id: str) -> None:
    with SessionLocal() as db:
        task = db.get(DetectionTask, UUID(task_id))
        if task is None or task.status != "pending":
            return
        task.status = "running"
        task.started_at = _now()
        db.commit()
        initial_metadata = task.run_metadata or {}
    spec = _HTTP_SPECS.pop(task_id, None)
    if spec is None:
        _finish_failed(task_id, "HTTP request specification was not available")
        return
    task_dir = Path(get_settings().data_root).resolve() / f"raw/coraza/{task_id}"
    task_dir.mkdir(parents=True, exist_ok=True)
    audit_path = Path(get_settings().coraza_audit_log)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with _CORAZA_LOCK:
            offset = audit_path.stat().st_size if audit_path.exists() else 0
            response = CorazaClient(get_settings().coraza_url).send(spec)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if audit_path.exists() and audit_path.stat().st_size > offset:
                    break
                time.sleep(0.05)
            size = audit_path.stat().st_size if audit_path.exists() else 0
            if size <= offset:
                raise AdapterError("Coraza audit log was not written")
            with audit_path.open("rb") as handle:
                handle.seek(offset)
                audit_bytes = handle.read(size - offset)
            (task_dir / "audit.log").write_bytes(audit_bytes)

        adapter_result = parse_coraza(
            task_dir,
            task_id,
            response.status_code,
            spec.method,
            spec.path,
        )
        metadata = {
            **initial_metadata,
            "http_status": response.status_code,
            "audit_bytes": len(audit_bytes),
            "engine_version": get_settings().coraza_version,
            "response_prefix": response.text[:500],
        }
        _persist_success(
            task_id,
            adapter_result,
            task_dir,
            get_settings().coraza_version,
            metadata,
        )
    except (EngineError, AdapterError, AppError, OSError, ValueError) as exc:
        logger.warning("Coraza task %s failed: %s", task_id, exc)
        _finish_failed(task_id, f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected Coraza task failure %s", task_id)
        _finish_failed(task_id, f"{type(exc).__name__}: {exc}")


def engine_statuses() -> list[EngineStatus]:
    settings = get_settings()
    now = _now()
    results: list[EngineStatus] = []
    if not settings.detection_enabled:
        return [
            EngineStatus(engine=engine, status="down", detail="detection disabled", checked_at=now)
            for engine in ("suricata", "zeek", "coraza")
        ]
    for engine in ("suricata", "zeek"):
        try:
            health = _client(engine).health()
            results.append(
                EngineStatus(
                    engine=engine,
                    status="up" if health.get("status") == "up" else "degraded",
                    version=health.get("version"),
                    rules_loaded=bool(health.get("rules_loaded")),
                    detail=None,
                    checked_at=now,
                )
            )
        except EngineError as exc:
            results.append(
                EngineStatus(engine=engine, status="down", detail=str(exc)[:500], checked_at=now)
            )
    try:
        import socket
        from urllib.parse import urlparse

        parsed = urlparse(settings.coraza_url)
        host = parsed.hostname or "coraza"
        port = parsed.port or 8080
        with socket.create_connection((host, port), timeout=3):
            pass
        results.append(
            EngineStatus(
                engine="coraza",
                status="up",
                version=settings.coraza_version,
                rules_loaded=None,
                detail="TCP port reachable; CRS rule loading is not verified",
                checked_at=now,
            )
        )
    except Exception as exc:  # noqa: BLE001
        results.append(
            EngineStatus(engine="coraza", status="down", detail=str(exc)[:500], checked_at=now)
        )
    return results


def task_logs(db, task_id: str, file: str | None, offset: int, limit: int) -> TaskLogsResponse:
    task = get_task(db, task_id)
    task_dir = _raw_dir(task)
    if not task_dir.is_dir():
        return TaskLogsResponse(task_id=task.task_id, files=[], total_size=0)
    allowed = _CORAZA_FILES if task.engine == "coraza" else _NETWORK_FILES
    files = [
        RawLogFile(name=path.name, size=path.stat().st_size)
        for path in sorted(task_dir.iterdir())
        if path.is_file() and path.name in allowed
    ]
    if file is None:
        preferred = {"suricata": "eve.json", "zeek": "conn.log", "coraza": "audit.log"}.get(
            task.engine
        )
        file = preferred if preferred in {item.name for item in files} else (files[0].name if files else None)
    if file is None:
        return TaskLogsResponse(task_id=task.task_id, files=files)
    if Path(file).name != file or file not in allowed:
        raise AppError("Unsupported raw log file", status_code=400, code="invalid_log_file")
    path = task_dir / file
    if not path.is_file():
        raise AppError("Raw log file not found", status_code=404, code="log_not_found")
    total = path.stat().st_size
    safe_limit = min(max(limit, 1), 262144)
    with path.open("rb") as handle:
        handle.seek(min(offset, total))
        data = handle.read(safe_limit)
    return TaskLogsResponse(
        task_id=task.task_id,
        file=file,
        files=files,
        offset=offset,
        limit=safe_limit,
        total_size=total,
        content=data.decode("utf-8", errors="replace"),
        truncated=offset + len(data) < total,
    )


def samples() -> list[dict[str, int | str]]:
    return list_samples()
