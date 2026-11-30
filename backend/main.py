
import os
import time
import json
import uuid
from backend.database import connect as open_database
from backend.database import using_postgres
import threading

from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from backend.diagnostics import (
    system_metrics,
    network_diagnostics,
    disk_investigation,
    top_processes,
    windows_services,
    windows_event_logs,
    flush_dns
)

from backend.ai_engine import (
    classify_incident,
    investigate,
    evaluate_evidence,
    collect_evidence
)


load_dotenv()

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "incidents.db"

LOCK = threading.RLock()

LATEST = {}

CPU_THRESHOLD = float(
    os.getenv("CPU_THRESHOLD", "85")
)

RAM_THRESHOLD = float(
    os.getenv("RAM_THRESHOLD", "85")
)

DISK_THRESHOLD = float(
    os.getenv("DISK_THRESHOLD", "90")
)

INTERVAL = max(
    5, int(os.getenv("MONITOR_INTERVAL", "10"))
)


def db():
    return open_database(DB)


def initialize_database():
    if using_postgres():
        return

    with db() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS tickets (
                id TEXT PRIMARY KEY,
                kind TEXT,
                title TEXT,
                evidence TEXT,
                priority TEXT,
                status TEXT,
                created REAL,
                due REAL,
                resolution TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY,
                ticket TEXT,
                action TEXT,
                ts REAL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id TEXT,
                report TEXT,
                created REAL
            )
        """)


def audit(ticket_id, action):

    with LOCK, db() as connection:

        connection.execute("""
            INSERT INTO audit (
                ticket, action, ts
            )
            VALUES (?, ?, ?)
        """, (
            ticket_id,
            action,
            time.time()
        ))


def create_ticket(
    kind,
    title,
    evidence,
    priority="High",
    deduplicate=True
):

    with LOCK, db() as connection:

        if deduplicate:

            existing = connection.execute("""
                SELECT id FROM tickets
                WHERE kind = ?
                AND status != 'Resolved'
            """, (kind,)).fetchone()

            if existing:
                return existing["id"]

        ticket_id = (
            "INC-" +
            uuid.uuid4().hex[:8].upper()
        )

        now = time.time()

        sla = (
            900 if priority == "High"
            else 3600
        )

        connection.execute("""
            INSERT INTO tickets
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            ticket_id,
            kind,
            title,
            str(evidence),
            priority,
            "Open",
            now,
            now + sla,
            ""
        ))

        connection.execute("""
            INSERT INTO audit (
                ticket, action, ts
            )
            VALUES (?, ?, ?)
        """, (
            ticket_id,
            "Incident created",
            now
        ))

        return ticket_id


def get_ticket(ticket_id):

    with db() as connection:

        ticket = connection.execute("""
            SELECT * FROM tickets
            WHERE id = ?
        """, (ticket_id,)).fetchone()

    if not ticket:

        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return dict(ticket)


def save_investigation(ticket_id, report):

    with LOCK, db() as connection:

        connection.execute("""
            INSERT INTO investigations (
                ticket_id, report, created
            )
            VALUES (?, ?, ?)
        """, (
            ticket_id,
            json.dumps(report, default=str),
            time.time()
        ))


def monitor_once():

    global LATEST

    metrics = system_metrics()
    network = network_diagnostics()

    with LOCK:

        LATEST = {
            "metrics": metrics,
            "network": network,
            "updated": time.time()
        }

    thresholds = {

        "cpu": CPU_THRESHOLD,
        "ram": RAM_THRESHOLD,
        "disk": DISK_THRESHOLD
    }

    for kind, threshold in thresholds.items():

        if metrics[kind] >= threshold:

            create_ticket(
                kind,
                f"High {kind.upper()} usage",
                (
                    f"Actual usage: {metrics[kind]}%. "
                    f"Threshold: {threshold}%."
                )
            )

    if not network["dns"]:

        create_ticket(
            "dns",
            "DNS resolution failure",
            network["errors"]
        )

    elif not network["tcp443"]:

        create_ticket(
            "tcp",
            "TCP connectivity failure",
            network["errors"]
        )

    else:

        code = network["http"]

        if code is None or not 200 <= code < 400:

            create_ticket(
                "http",
                "HTTP availability failure",
                f"HTTP response: {code}"
            )


def monitoring_worker(stop_event):

    while not stop_event.is_set():

        try:

            monitor_once()

        except Exception as error:

            print(
                "Monitoring error:", error
            )

        stop_event.wait(INTERVAL)


@asynccontextmanager
async def lifespan(app):

    initialize_database()

    stop_event = threading.Event()

    worker = threading.Thread(
        target=monitoring_worker,
        args=(stop_event,),
        daemon=True
    )

    worker.start()

    yield

    stop_event.set()
    worker.join(timeout=2)


app = FastAPI(
    title="ResolveOps AI",
    version="3.0.0",
    description=(
        "Intelligent IT Service Desk and "
        "Infrastructure Troubleshooting System"
    ),
    lifespan=lifespan
)


class IncidentRequest(BaseModel):

    title: str = Field(
        min_length=1,
        max_length=200
    )

    evidence: str = Field(
        min_length=1,
        max_length=5000
    )


class ApprovalRequest(BaseModel):

    approved: bool = False


@app.get("/", response_class=HTMLResponse)
def home():

    return (
        ROOT / "dashboard.html"
    ).read_text(encoding="utf-8")


@app.get("/health")
def health():

    return {
        "application": "ResolveOps AI",
        "status": "Running",
        "version": "3.0.0"
    }


@app.get("/api/status")
def status():

    with LOCK:
        return dict(LATEST)


@app.get("/api/system/metrics")
def metrics():

    return system_metrics()


@app.get("/api/processes")
def processes():

    return top_processes()


@app.get("/api/diagnostics/disk")
def diagnose_disk():

    return disk_investigation()


@app.get("/api/diagnostics/network")
def diagnose_network():

    return network_diagnostics()


@app.get("/api/diagnostics/services")
def diagnose_services():

    return windows_services()


@app.get("/api/diagnostics/eventlogs")
def diagnose_eventlogs():

    return windows_event_logs()


@app.get("/api/tickets")
def tickets():

    with db() as connection:

        rows = connection.execute("""
            SELECT * FROM tickets
            ORDER BY created DESC
        """).fetchall()

    return [dict(row) for row in rows]


@app.post("/api/tickets")
def report_incident(data: IncidentRequest):

    title = data.title.strip()
    evidence = data.evidence.strip()

    if not title or not evidence:

        raise HTTPException(
            400, "Title and evidence are required"
        )

    kind = classify_incident(
        title, evidence
    )

    ticket_id = create_ticket(
        kind,
        title,
        evidence,
        priority="Medium",
        deduplicate=False
    )

    return {
        "message": "Incident created",
        "incident_id": ticket_id,
        "category": kind
    }


@app.get("/api/tickets/{ticket_id}/diagnose")
def diagnose_ticket(ticket_id: str):

    ticket = get_ticket(ticket_id)

    report = investigate(ticket)

    save_investigation(
        ticket_id, report
    )

    audit(
        ticket_id,
        "Diagnostic investigation completed"
    )

    return report


@app.get("/api/tickets/{ticket_id}/history")
def investigation_history(ticket_id: str):

    get_ticket(ticket_id)

    with db() as connection:

        rows = connection.execute("""
            SELECT * FROM investigations
            WHERE ticket_id = ?
            ORDER BY created DESC
        """, (ticket_id,)).fetchall()

    return [
        {
            "id": row["id"],
            "created": row["created"],
            "report": json.loads(row["report"])
        }
        for row in rows
    ]


@app.post("/api/tickets/{ticket_id}/verify")
def verify_resolution(ticket_id: str):

    ticket = get_ticket(ticket_id)

    if ticket["status"] == "Resolved":

        return {
            "incident_id": ticket_id,
            "status": "Resolved",
            "message": "Incident already resolved"
        }

    evidence = collect_evidence(
        ticket["kind"]
    )

    finding = evaluate_evidence(
        ticket["kind"], evidence
    )

    if finding["issue_confirmed"] is False:

        # Automatic closure is restricted to
        # monitoring incidents with measurable checks.

        if ticket["priority"] != "High":

            return {
                "incident_id": ticket_id,
                "status": "Open",
                "verification": finding,
                "message": (
                    "Monitoring check is healthy. "
                    "Manual incident symptoms still "
                    "require confirmation."
                )
            }

        with LOCK, db() as connection:

            connection.execute("""
                UPDATE tickets
                SET status = 'Resolved',
                    resolution = ?
                WHERE id = ?
            """, (
                finding["finding"],
                ticket_id
            ))

        audit(
            ticket_id,
            "Resolution verified and incident closed"
        )

        return {
            "incident_id": ticket_id,
            "status": "Resolved",
            "verification": finding
        }

    audit(
        ticket_id,
        "Resolution verification unsuccessful"
    )

    return {
        "incident_id": ticket_id,
        "status": ticket["status"],
        "verification": finding,
        "message": (
            "Issue remains active or "
            "requires manual investigation."
        )
    }


@app.post("/api/tickets/{ticket_id}/remediate")
def remediate(
    ticket_id: str,
    approval: ApprovalRequest
):

    ticket = get_ticket(ticket_id)

    if not approval.approved:

        raise HTTPException(
            400, "Explicit approval required"
        )

    if ticket["status"] == "Resolved":

        raise HTTPException(
            400, "Incident already resolved"
        )

    if ticket["kind"] != "dns":

        raise HTTPException(
            400,
            "Automated remediation is only "
            "available for DNS incidents"
        )

    before = network_diagnostics()

    if before["dns"]:

        return {
            "message": (
                "DNS currently works. "
                "No remediation executed."
            ),
            "verification": verify_resolution(
                ticket_id
            )
        }

    audit(
        ticket_id,
        "DNS remediation approved"
    )

    action = flush_dns()

    audit(
        ticket_id,
        "DNS flush attempted: " +
        str(action["success"])
    )

    verification = verify_resolution(
        ticket_id
    )

    return {
        "incident_id": ticket_id,
        "before": before,
        "remediation": action,
        "verification": verification
    }


@app.get("/api/audit")
def audit_history():

    with db() as connection:

        rows = connection.execute("""
            SELECT * FROM audit
            ORDER BY ts DESC
            LIMIT 100
        """).fetchall()

    return [dict(row) for row in rows]
