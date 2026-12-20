"""Smoke tests for the ShopLite chaos endpoints."""

import logging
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


def test_memory_leak_is_capped(monkeypatch):
    monkeypatch.setattr(shop, "LEAK_CAP_BYTES", 2 * 1024 * 1024)
    client.post("/chaos", json={"memory_leak_mb_per_req": 1})
    for _ in range(5):
        client.get("/api/stock")
    assert len(shop._leak) == 2
    client.post("/chaos", json={})
    assert shop._leak == []


def test_chaos_validation():
    assert client.post("/chaos", json={"error_rate": 3}).status_code == 422


def test_chaos_update_is_not_sent_to_log_handlers(capsys):
    """Agents read Loki; a "chaos updated" line there would give the root cause away."""
    records = []

    class Capture(logging.Handler):  # stands in for LokiHandler
        def emit(self, record):
            records.append(record.getMessage())

    handler = Capture()
    shop.log.addHandler(handler)
    try:
        client.post("/chaos", json={"error_rate": 1.0, "error_message": "db pool exhausted"})
        client.get("/api/stock")
        client.post("/chaos", json={})
    finally:
        shop.log.removeHandler(handler)
    assert any("db pool exhausted" in r for r in records)  # normal logs still flow
    assert not any("chaos updated" in r for r in records)
    assert "chaos updated" in capsys.readouterr().out
