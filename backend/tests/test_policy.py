from __future__ import annotations

from backend.policy.service import is_whitelisted


def _payload(**overrides):
    value = {
        "name": "pytest block",
        "action": "block",
        "ttl_seconds": 60,
        "reason": "pytest policy centre verification",
        "selector": {"src_ip": "10.0.0.2", "direction": "both", "protocol": "any"},
    }
    value.update(overrides)
    return value


def test_policy_create_list_and_revoke(client) -> None:
    created = client.post("/api/v1/policies", json=_payload())
    assert created.status_code == 201
    body = created.json()
    # Intake -> validate -> approve: an explicit operator request is the
    # authorisation, so the API never leaves a policy stuck in `pending`.
    assert body["state"] == "approved"
    assert body["source"] == "api"
    assert body["selector"]["src_ip"] == "10.0.0.2"
    policy_id = body["policy_id"]

    listed = client.get("/api/v1/policies?limit=10")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["policy_id"] == policy_id

    revoked = client.post(f"/api/v1/policies/{policy_id}/revoke")
    assert revoked.status_code == 200
    assert revoked.json()["state"] == "revoke_requested"


def test_policy_whitelist_is_rejected(client) -> None:
    response = client.post("/api/v1/policies", json=_payload(selector={"src_ip": "10.0.0.1"}))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "policy_whitelisted"


def test_policy_rejects_unimplemented_port_scope(client) -> None:
    response = client.post(
        "/api/v1/policies",
        json=_payload(selector={"src_ip": "10.0.0.2", "dst_port": 80}),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "policy_scope_not_supported"


def test_policy_rejects_unimplemented_destination_scope(client) -> None:
    response = client.post(
        "/api/v1/policies",
        json=_payload(selector={"src_ip": "10.0.0.2", "dst_ip": "203.0.113.10"}),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "policy_scope_not_supported"


def test_policy_ttl_is_bounded(client) -> None:
    response = client.post("/api/v1/policies", json=_payload(ttl_seconds=1))
    assert response.status_code == 422


def test_policy_whitelist_helper() -> None:
    assert is_whitelisted("127.0.0.1")
    assert is_whitelisted("10.0.0.1")
    assert not is_whitelisted("10.0.0.2")
    assert not is_whitelisted("not-an-ip")


def test_default_whitelist_protects_loopback() -> None:
    """A fresh deployment must not be able to block its own management path."""
    from backend.core.config import Settings

    default = Settings.model_fields["policy_whitelist"].default
    assert "127.0.0.0/8" in default
    assert "::1/128" in default


def test_empty_whitelist_protects_nothing(monkeypatch) -> None:
    """Pins the failure mode that the startup warning exists to surface."""
    from backend.core.config import Settings
    from backend.policy import service

    settings = Settings(
        database_url="postgresql+psycopg://unused/unused",
        policy_whitelist="",
    )
    monkeypatch.setattr(service, "get_settings", lambda: settings)

    assert service.whitelist_networks() == []
    assert service.is_whitelisted("127.0.0.1") is False
