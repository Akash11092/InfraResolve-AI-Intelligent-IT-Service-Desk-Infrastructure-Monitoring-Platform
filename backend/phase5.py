
from fastapi import Request, HTTPException, Query
from fastapi.responses import HTMLResponse, Response

from backend import main as core

from backend.secure_main import (
    app,
    ROOT
)

from backend.analytics import (
    initialize_analytics,
    save_metrics,
    get_history,
    performance_summary,
    incident_analytics,
    export_csv
)


initialize_analytics()

app.version = "5.0.0"

original_monitor = core.monitor_once


def monitor_with_history():

    original_monitor()

    with core.LOCK:

        snapshot = dict(core.LATEST)

    save_metrics(snapshot)


core.monitor_once = monitor_with_history


def require_support(request):

    user = request.state.user

    if user["role"] not in {
        "admin", "engineer"
    }:

        raise HTTPException(
            403,
            "Support access required"
        )


@app.get("/analytics", response_class=HTMLResponse)
def analytics_page(request: Request):

    require_support(request)

    return (
        ROOT / "analytics.html"
    ).read_text(encoding="utf-8")


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):

    if request.state.user["role"] != "admin":

        raise HTTPException(
            403,
            "Administrator access required"
        )

    return (
        ROOT / "admin.html"
    ).read_text(encoding="utf-8")


@app.get("/api/analytics/history")
def history(
    request: Request,
    hours: int = Query(24, ge=1, le=720)
):

    require_support(request)

    return get_history(hours)


@app.get("/api/analytics/performance")
def performance(
    request: Request,
    hours: int = Query(24, ge=1, le=720)
):

    require_support(request)

    return performance_summary(hours)


@app.get("/api/analytics/incidents")
def incidents(request: Request):

    require_support(request)

    return incident_analytics()


@app.get("/api/analytics/export")
def export(
    request: Request,
    hours: int = Query(24, ge=1, le=720)
):

    require_support(request)

    return Response(
        content=export_csv(hours),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                "attachment; filename=ResolveOps_Metrics.csv"
        }
    )


@app.get("/api/version")
def version():

    return {
        "application": "ResolveOps AI",
        "version": "5.0.0"
    }
