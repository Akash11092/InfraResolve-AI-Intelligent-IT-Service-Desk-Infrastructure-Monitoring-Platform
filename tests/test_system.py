
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from backend.phase8 import app
from backend.diagnostics import system_metrics


ROOT = Path(__file__).resolve().parent.parent

client = TestClient(
    app,
    base_url="http://localhost"
)


def test_login_page():
    response = client.get("/login")

    assert response.status_code == 200


def test_dashboard_requires_login():
    response = client.get(
        "/",
        follow_redirects=False
    )

    assert response.status_code in (302, 303, 307)


def test_metrics_require_authentication():
    response = client.get("/api/system/metrics")

    assert response.status_code == 401


def test_admin_requires_authentication():
    response = client.get(
        "/api/admin/project-status"
    )

    assert response.status_code == 401


def test_invalid_login():
    response = client.post(
        "/api/auth/login",
        headers={"Origin": "http://localhost"},
        json={
            "username": "invalid-test-account",
            "password": "invalid-test-password"
        }
    )

    assert response.status_code == 401


def test_heartbeat_validation():
    response = client.post(
        "/api/agent/heartbeat",
        json={}
    )

    assert response.status_code == 422


def test_unauthorized_device():
    response = client.post(
        "/api/agent/heartbeat",
        headers={
            "Authorization": "Bearer invalid-token"
        },
        json={
            "device_id": "DEV-INVALID-TEST",
            "hostname": "TEST-PC",
            "os": "Windows",
            "cpu": 10,
            "ram": 20,
            "disk": 30,
            "uptime": 1
        }
    )

    assert response.status_code in (401, 403)


def test_real_system_metrics():
    metrics = system_metrics()

    for key in ("cpu", "ram", "disk"):
        assert 0 <= metrics[key] <= 100

    assert metrics["hostname"]
    assert metrics["processes"] > 0


def test_database_integrity():
    database = ROOT / "incidents.db"

    assert database.exists()

    conn = sqlite3.connect(database)

    try:
        result = conn.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        assert result == "ok"

    finally:
        conn.close()


def test_security_headers():
    response = client.get("/login")

    assert response.headers[
        "X-Content-Type-Options"
    ] == "nosniff"

    assert response.headers[
        "X-Frame-Options"
    ] == "DENY"
