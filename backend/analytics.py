
import time
from backend.database import connect as open_database
from backend.database import using_postgres
import csv
import io

from pathlib import Path
from contextlib import closing

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "incidents.db"

RETENTION_DAYS = 30


def connect():
    return open_database(DB)


def initialize_analytics():
    if using_postgres():
        return

    with closing(connect()) as conn, conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS monitoring_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                cpu REAL,
                ram REAL,
                disk REAL,
                response_ms REAL,
                http_status INTEGER,
                dns_ok INTEGER,
                tcp_ok INTEGER
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_monitoring_time
            ON monitoring_history(timestamp)
        """)


def save_metrics(status):

    metrics = status.get("metrics", {})
    network = status.get("network", {})

    if not metrics:
        return

    timestamp = status.get(
        "updated", time.time()
    )

    with closing(connect()) as conn, conn:

        conn.execute("""
            INSERT INTO monitoring_history (
                timestamp,
                cpu,
                ram,
                disk,
                response_ms,
                http_status,
                dns_ok,
                tcp_ok
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            metrics.get("cpu"),
            metrics.get("ram"),
            metrics.get("disk"),
            network.get("response_ms"),
            network.get("http"),
            int(bool(network.get("dns"))),
            int(network.get("tcp443") is True)
        ))

        cutoff = (
            time.time() -
            RETENTION_DAYS * 86400
        )

        conn.execute("""
            DELETE FROM monitoring_history
            WHERE timestamp < ?
        """, (cutoff,))


def get_history(hours=24):

    hours = max(1, min(hours, 720))

    start = time.time() - hours * 3600

    # Aggregate readings to keep charts responsive.
    bucket = max(10, hours * 3600 // 500)

    with closing(connect()) as conn:

        rows = conn.execute("""
            SELECT
                MIN(timestamp) AS timestamp,
                ROUND(CAST(AVG(cpu) AS NUMERIC), 2) AS cpu,
                ROUND(CAST(AVG(ram) AS NUMERIC), 2) AS ram,
                ROUND(CAST(AVG(disk) AS NUMERIC), 2) AS disk,
                ROUND(CAST(AVG(response_ms) AS NUMERIC), 2)
                    AS response_ms,
                COUNT(*) AS samples
            FROM monitoring_history
            WHERE timestamp >= ?
            GROUP BY FLOOR(timestamp / ?)
            ORDER BY timestamp ASC
        """, (start, bucket)).fetchall()

    return [dict(row) for row in rows]


def performance_summary(hours=24):

    hours = max(1, min(hours, 720))

    start = time.time() - hours * 3600

    with closing(connect()) as conn:

        row = conn.execute("""
            SELECT
                COUNT(*) AS total_samples,
                ROUND(CAST(AVG(cpu) AS NUMERIC), 2) AS avg_cpu,
                ROUND(CAST(MAX(cpu) AS NUMERIC), 2) AS peak_cpu,
                ROUND(CAST(AVG(ram) AS NUMERIC), 2) AS avg_ram,
                ROUND(CAST(MAX(ram) AS NUMERIC), 2) AS peak_ram,
                ROUND(CAST(AVG(disk) AS NUMERIC), 2) AS avg_disk,
                ROUND(CAST(MAX(disk) AS NUMERIC), 2) AS peak_disk,
                ROUND(CAST(AVG(response_ms) AS NUMERIC), 2)
                    AS avg_response_ms,
                ROUND(
                    100.0 * AVG(
                        CASE
                            WHEN http_status >= 200
                            AND http_status < 400
                            THEN 1
                            ELSE 0
                        END
                    ), 2
                ) AS http_success_rate
            FROM monitoring_history
            WHERE timestamp >= ?
        """, (start,)).fetchone()

    return dict(row)


def incident_analytics():

    now = time.time()

    with closing(connect()) as conn:

        total = conn.execute("""
            SELECT COUNT(*) AS count FROM tickets
        """).fetchone()["count"]

        resolved = conn.execute("""
            SELECT COUNT(*) AS count FROM tickets
            WHERE status = 'Resolved'
        """).fetchone()["count"]

        breached = conn.execute("""
            SELECT COUNT(*) AS count FROM tickets
            WHERE status != 'Resolved'
            AND due <= ?
        """, (now,)).fetchone()["count"]

        categories = conn.execute("""
            SELECT
                kind AS category,
                COUNT(*) AS total
            FROM tickets
            GROUP BY kind
            ORDER BY total DESC
        """).fetchall()

        priorities = conn.execute("""
            SELECT
                priority,
                COUNT(*) AS total
            FROM tickets
            GROUP BY priority
        """).fetchall()

        date_expression = (
            'CAST(CAST(to_timestamp(created) AS DATE) AS TEXT)'
            if using_postgres()
            else "DATE(created, 'unixepoch', 'localtime')"
        )
        daily = conn.execute(f"""
            SELECT
                {date_expression} AS date,
                COUNT(*) AS total
            FROM tickets
            GROUP BY date
            ORDER BY date ASC
        """).fetchall()

    return {
        "total": total,
        "resolved": resolved,
        "active": total - resolved,
        "active_sla_breaches": breached,

        "resolution_rate": round(
            resolved / total * 100, 2
        ) if total else None,

        "categories": [
            dict(row) for row in categories
        ],

        "priorities": [
            dict(row) for row in priorities
        ],

        "daily_incidents": [
            dict(row) for row in daily
        ]
    }


def export_csv(hours=24):

    hours = max(1, min(hours, 720))

    start = time.time() - hours * 3600

    with closing(connect()) as conn:

        rows = conn.execute("""
            SELECT *
            FROM monitoring_history
            WHERE timestamp >= ?
            ORDER BY timestamp ASC
        """, (start,)).fetchall()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Timestamp",
        "CPU Percent",
        "RAM Percent",
        "Disk Percent",
        "Response Time MS",
        "HTTP Status",
        "DNS Success",
        "TCP Success"
    ])

    for row in rows:

        writer.writerow([
            time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(row["timestamp"])
            ),
            row["cpu"],
            row["ram"],
            row["disk"],
            row["response_ms"],
            row["http_status"],
            row["dns_ok"],
            row["tcp_ok"]
        ])

    return output.getvalue()
