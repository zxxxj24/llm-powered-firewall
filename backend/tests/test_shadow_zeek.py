"""Regression coverage for both Zeek enforcement paths in Web shadow mode."""

import json
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from backend.core.config import Settings
from backend.models.policy import Policy
from backend.models.security_event import SecurityEvent
from gateway.policy_detector import detector


@pytest.mark.parametrize("database_available", [True, False])
@pytest.mark.parametrize("mode", ["shadow", "soft_actions"])
def test_shadow_zeek_observes_without_authorizing_or_applying_a_block(
    db, tmp_path, monkeypatch, database_available, mode
) -> None:
    settings = Settings(
        firewall_mode=mode, llm_enabled=False, llm_provider="disabled",
        service_control_service_id="test-service",
        service_control_token_file=str(tmp_path / "token"),
    )
    monkeypatch.setattr(detector, "get_settings", lambda: settings)
    audit_path = tmp_path / "detector-audit.jsonl"
    zeek = detector.BehaviourDetector(
        {"audit_spool": str(audit_path), "state_file": str(tmp_path / "state.json")}
    )
    block = Mock()
    monkeypatch.setattr(zeek.dataset, "block", block)
    if not database_available:
        monkeypatch.setattr(
            detector, "SessionLocal", Mock(side_effect=OperationalError(None, None, OSError("offline")))
        )

    zeek.trigger(
        kind="port_scan",
        src="192.0.2.20",
        dst="192.0.2.30",
        dst_port=None,
        protocol="tcp",
        details={"unique_ports": 20, "threshold": 20},
        window_start=1.0,
    )

    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    assert audit["route"] == "auto_block"
    assert audit["state"] == ("observed" if database_available else "observation_write_failed")
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == audit["event_id"]))
    if database_available:
        assert event is not None
        assert event.policy_id is None
    else:
        assert event is None
    assert db.scalars(select(Policy)).all() == []
    block.assert_not_called()
