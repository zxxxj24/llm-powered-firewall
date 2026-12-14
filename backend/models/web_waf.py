"""Structured Coraza audit evidence, keyed by service and native transaction."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, Integer, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base


class WebWafTransaction(Base):
    __tablename__ = "web_waf_transactions"

    service_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    coraza_transaction_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[UUID | None]
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())
    interrupted: Mapped[bool]
    complete: Mapped[bool]
    rule_ids: Mapped[list[int]] = mapped_column(ARRAY(Integer))
    request_method: Mapped[str | None] = mapped_column(String(8))
    request_path: Mapped[str | None] = mapped_column(String(96))
    request_excerpt: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))

    __table_args__ = (
        UniqueConstraint("service_id", "request_id", name="uq_web_waf_service_request"),
    )


class WebIngressReceipt(Base):
    __tablename__ = "web_ingress_receipts"

    service_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    status_code: Mapped[int]
    returned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    response_bytes: Mapped[int | None] = mapped_column(Integer)

    __table_args__ = (
        CheckConstraint("status_code BETWEEN 100 AND 599", name="ck_web_ingress_status"),
    )
