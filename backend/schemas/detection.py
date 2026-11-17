from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from backend.schemas.common import ApiModel

EngineName = Literal["suricata", "zeek", "coraza"]
InputType = Literal["pcap", "http"]
TaskStatus = Literal["pending", "running", "succeeded", "failed"]


class HttpRequestSpec(ApiModel):
    method: Literal["GET", "POST"] = "GET"
    path: str = Field(default="/", min_length=1, max_length=2048)
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, max_length=65536)
    content_type: str = Field(default="text/plain", max_length=128)
    json_body: dict[str, Any] | None = None
    form_body: dict[str, str] | None = None

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("path must start with /")
        if "://" in value or "\x00" in value or "\n" in value or "\r" in value:
            raise ValueError("path must be a relative HTTP path")
        return value

    @model_validator(mode="after")
    def _one_body(self) -> "HttpRequestSpec":
        selected = sum(item is not None for item in (self.body, self.json_body, self.form_body))
        if selected > 1:
            raise ValueError("only one of body, json_body, form_body may be set")
        return self


class DetectionTaskCreate(ApiModel):
    engine: EngineName
    input_type: InputType
    pcap_file: str | None = Field(default=None, max_length=255)
    http: HttpRequestSpec | None = None

    @model_validator(mode="after")
    def _validate_input(self) -> "DetectionTaskCreate":
        if self.input_type == "pcap":
            if self.engine not in {"suricata", "zeek"}:
                raise ValueError("pcap input requires engine suricata or zeek")
            if not self.pcap_file:
                raise ValueError("pcap_file is required for pcap input")
            if self.http is not None:
                raise ValueError("http must not be set for pcap input")
        else:
            if self.engine != "coraza":
                raise ValueError("http input requires engine coraza")
            if self.http is None:
                raise ValueError("http is required for http input")
            if self.pcap_file:
                raise ValueError("pcap_file must not be set for http input")
        return self


class DetectionTaskRead(ApiModel):
    task_id: UUID
    engine: EngineName
    input_type: InputType
    input_reference: str
    status: TaskStatus
    started_at: datetime | None
    finished_at: datetime | None
    engine_version: str | None
    raw_output_path: str
    parsed_event_count: int
    alert_count: int
    error_message: str | None
    run_metadata: dict[str, Any] | None
    created_at: datetime


class DetectionTaskList(ApiModel):
    items: list[DetectionTaskRead]
    total: int = Field(ge=0)


class EngineStatus(ApiModel):
    engine: EngineName
    status: Literal["up", "down", "degraded"]
    version: str | None = None
    rules_loaded: bool | None = None
    detail: str | None = None
    checked_at: datetime


class RawLogFile(ApiModel):
    name: str
    size: int = Field(ge=0)


class TaskLogsResponse(ApiModel):
    task_id: UUID
    file: str | None = None
    files: list[RawLogFile] = Field(default_factory=list)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=65536, ge=1)
    total_size: int = Field(default=0, ge=0)
    content: str = ""
    truncated: bool = False


class SampleFile(ApiModel):
    name: str
    size: int = Field(ge=0)
