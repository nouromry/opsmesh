"""Smoke tests for the ShopLite chaos endpoints."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parents[1] / "services" / "shop"))
import app as shop  # noqa: E402

client = TestClient(shop.app)


def test_healthy_leaf_service():
    client.post("/chaos", json={})
    assert client.get("/api/stock").status_code == 200


def test_error_injection():
    client.post("/chaos", json={"error_rate": 1.0, "error_message": "db pool exhausted"})
    r = client.get("/api/stock")
    assert r.status_code == 500 and r.json()["detail"] == "db pool exhausted"
    client.post("/chaos", json={})


def test_metrics_exposed():
    client.get("/api/stock")
    body = client.get("/metrics").text
    assert "http_requests_total" in body and "shop_build_info" in body


def test_chaos_validation():
    assert client.post("/chaos", json={"error_rate": 3}).status_code == 422
