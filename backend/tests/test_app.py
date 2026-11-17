from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import app


def test_app_startup_and_openapi(client: TestClient) -> None:
    response = client.get("/api/v1/openapi.json")
    assert response.status_code == 200
    spec = response.json()
    assert spec["info"]["title"] == "LLM-Intelligent-Firewall API"
    assert "/api/v1/health" in spec["paths"]
    assert "/api/v1/ready" in spec["paths"]
    assert "/api/v1/stats/overview" in spec["paths"]
    assert "/api/v1/events" in spec["paths"]

    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "text/html" in docs.headers["content-type"]


def test_root_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "LLM-Intelligent-Firewall"
    assert body["api"] == "/api/v1"
