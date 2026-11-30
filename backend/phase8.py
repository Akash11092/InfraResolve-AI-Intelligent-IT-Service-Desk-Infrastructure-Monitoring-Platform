
from backend.database import connect as open_database
from backend.database import using_postgres
import time
import secrets
import hashlib
from contextlib import closing

from fastapi import Request, HTTPException
from fastapi.responses import HTMLResponse

from backend.phase7 import app, core_app, ROOT
from backend.main import audit


DB = ROOT / "incidents.db"

app.version = "8.0.0"
core_app.version = "8.0.0"


def connect():
    return open_database(DB)


def require_admin(request):
    user = getattr(request.state, "user", None)

    if not user or user["role"] != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required"
        )

    return user


def reconcile_disabled_devices():
    with closing(connect()) as conn:
        with conn:
            cursor = conn.execute("""
                UPDATE device_incidents
                SET status = 'Resolved',
                    resolved = ?
                WHERE status != 'Resolved'
                AND device_id IN (
                    SELECT id FROM devices
                    WHERE active = 0
                )
            """, (time.time(),))

            return cursor.rowcount


@core_app.post("/api/admin/devices/reconcile")
def reconcile_devices(request: Request):
    user = require_admin(request)

    count = reconcile_disabled_devices()

    audit(
        "DEVICE",
        f"{user['username']} closed "
        f"{count} decommissioned device incidents"
    )

    return {
        "message": "Device incidents reconciled",
        "resolved_incidents": count
    }


@core_app.post("/api/admin/devices/{device_id}/reactivate")
def reactivate_device(device_id: str, request: Request):
    user = require_admin(request)

    token = secrets.token_urlsafe(48)

    token_hash = hashlib.sha256(
        token.encode()
    ).hexdigest()

    with closing(connect()) as conn:
        with conn:
            device = conn.execute("""
                SELECT id, name, active
                FROM devices
                WHERE id = ?
            """, (device_id,)).fetchone()

            if not device:
                raise HTTPException(
                    status_code=404,
                    detail="Device not found"
                )

            if device["active"]:
                raise HTTPException(
                    status_code=409,
                    detail="Device is already active"
                )

            conn.execute("""
                UPDATE device_incidents
                SET status = 'Resolved',
                    resolved = ?
                WHERE device_id = ?
                AND status != 'Resolved'
            """, (time.time(), device_id))

            conn.execute("""
                UPDATE devices
                SET active = 1,
                    token_hash = ?,
                    last_seen = NULL,
                    cpu = NULL,
                    ram = NULL,
                    disk = NULL,
                    uptime = NULL
                WHERE id = ?
            """, (token_hash, device_id))

    audit(
        device_id,
        f"Device reactivated by {user['username']}"
    )

    return {
        "message": "Device reactivated",
        "device_id": device_id,
        "device_token": token,
        "warning": "Save this token securely"
    }


@core_app.get("/api/admin/project-status")
def project_status(request: Request):
    require_admin(request)

    with closing(connect()) as conn:
        if using_postgres():
            conn.execute("SELECT 1").fetchone()
            integrity = "Connection OK"
        else:
            integrity = conn.execute("PRAGMA quick_check").fetchone()[0]

        counts = conn.execute("""
            SELECT
                COUNT(*) AS registered,
                COALESCE(SUM(
                    CASE WHEN active = 0
                    THEN 1 ELSE 0 END
                ), 0) AS disabled,
                COALESCE(SUM(
                    CASE WHEN active = 1
                    THEN 1 ELSE 0 END
                ), 0) AS active
            FROM devices
        """).fetchone()

    return {
        "application": "ResolveOps AI",
        "version": "8.0.0",
        "database_integrity": integrity,
        "devices": dict(counts),
        "deployment": "Local development",
        "monitoring": "Live system telemetry"
    }


@core_app.get("/maintenance", response_class=HTMLResponse)
def maintenance_page(request: Request):
    require_admin(request)

    return HTMLResponse(
        (ROOT / "maintenance.html").read_text(
            encoding="utf-8"
        )
    )


NAVIGATION = """
<script>
(async function () {
    try {
        const response = await fetch("/api/auth/me");

        if (!response.ok) return;

        const user = await response.json();

        const version =
            document.getElementById("backendVersion");

        if (version) {
            version.textContent = "Backend version: 8.0.0";
        }

        if (user.role === "admin") {
            const button = document.createElement("button");

            button.textContent = "System Maintenance";

            button.style.cssText =
                "margin:10px;padding:12px;" +
                "background:#38bdf8;color:#071322;" +
                "border:0;border-radius:8px;cursor:pointer";

            button.onclick = function () {
                location.href = "/maintenance";
            };

            const header = document.querySelector("header");

            if (header) {
                header.after(button);
            } else {
                document.body.prepend(button);
            }
        }
    } catch (error) {
        console.error(error);
    }
})();
</script>
"""


@app.middleware("http")
async def final_integration(request, call_next):
    response = await call_next(request)

    if (
        request.method == "POST"
        and request.url.path.startswith("/api/devices/")
        and request.url.path.endswith("/disable")
        and response.status_code == 200
    ):
        reconcile_disabled_devices()

    if (
        request.method == "GET"
        and request.url.path == "/"
        and response.status_code == 200
        and "text/html" in response.headers.get(
            "content-type", ""
        )
    ):
        chunks = []

        async for chunk in response.body_iterator:
            chunks.append(chunk)

        html = b"".join(chunks).decode("utf-8")

        html = html.replace(
            "Phase 3 — Intelligent Troubleshooting",
            "Phase 8 — Integrated IT Operations"
        )

        html = html.replace(
            "5.0.0",
            "8.0.0"
        )

        html = html.replace(
            "</body>",
            NAVIGATION + "</body>"
        )

        headers = {
            key: value
            for key, value in response.headers.items()
            if key.lower() not in (
                "content-length",
                "content-type"
            )
        }

        response = HTMLResponse(
            html,
            headers=headers
        )

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    return response
