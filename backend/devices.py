
from backend.database import connect as open_database
from backend.database import using_postgres
import time
import secrets
import hashlib
import hmac
import uuid
import os

from pathlib import Path
from contextlib import closing


ROOT = Path(__file__).resolve().parent.parent

DB = ROOT / "incidents.db"

OFFLINE_SECONDS = 60

RETENTION_DAYS = 30


def connect():
    return open_database(DB)


def initialize_devices():
    if using_postgres():
        return

    with closing(connect()) as conn, conn:

        conn.executescript("""

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                hostname TEXT,
                os TEXT,
                active INTEGER DEFAULT 1,
                created REAL NOT NULL,
                last_seen REAL,
                cpu REAL,
                ram REAL,
                disk REAL,
                uptime REAL
            );

            CREATE TABLE IF NOT EXISTS device_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                timestamp REAL NOT NULL,
                cpu REAL,
                ram REAL,
                disk REAL,
                uptime REAL
            );

            CREATE TABLE IF NOT EXISTS device_incidents (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                evidence TEXT,
                priority TEXT NOT NULL,
                status TEXT NOT NULL,
                created REAL NOT NULL,
                resolved REAL
            );

            CREATE INDEX IF NOT EXISTS idx_device_metrics
            ON device_metrics(device_id, timestamp);

            CREATE UNIQUE INDEX IF NOT EXISTS idx_open_device_incident
            ON device_incidents(device_id, category)
            WHERE status = 'Open';

        """)


def hash_token(token):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def register_device(name):

    name = name.strip()

    if not name or len(name) > 100:

        raise ValueError("Invalid device name")

    device_id = "DEV-" + uuid.uuid4().hex[:16]

    token = secrets.token_urlsafe(48)

    with closing(connect()) as conn, conn:

        conn.execute("""

            INSERT INTO devices (
                id,
                name,
                token_hash,
                created
            )

            VALUES (?, ?, ?, ?)

        """, (

            device_id,
            name,
            hash_token(token),
            time.time()

        ))

    return {

        "device_id": device_id,
        "name": name,
        "token": token,

        "message":
            "Save this token securely. "
            "It will not be displayed again."
    }


def authenticate_device(device_id, token):

    if not token or len(token) > 200:

        return False

    with closing(connect()) as conn:

        row = conn.execute("""

            SELECT token_hash

            FROM devices

            WHERE id = ?

            AND active = 1

        """, (device_id,)).fetchone()

    if row is None:

        return False

    return hmac.compare_digest(

        row["token_hash"],

        hash_token(token)

    )


def create_incident(
    conn,
    device_id,
    category,
    title,
    evidence
):

    incident_id = (
        "DINC-" + uuid.uuid4().hex[:12]
    )

    conn.execute("""

        INSERT INTO device_incidents (
            id,
            device_id,
            category,
            title,
            evidence,
            priority,
            status,
            created
        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT DO NOTHING

    """, (

        incident_id,
        device_id,
        category,
        title,
        evidence,
        "High",
        "Open",
        time.time()

    ))


def resolve_incident(
    conn,
    device_id,
    category
):

    conn.execute("""

        UPDATE device_incidents

        SET status = 'Resolved',

            resolved = ?

        WHERE device_id = ?

        AND category = ?

        AND status = 'Open'

    """, (

        time.time(),
        device_id,
        category

    ))


def evaluate_metrics(
    conn,
    device_id,
    metrics
):

    thresholds = {

        "cpu": float(
            os.getenv("CPU_THRESHOLD", "85")
        ),

        "ram": float(
            os.getenv("RAM_THRESHOLD", "85")
        ),

        "disk": float(
            os.getenv("DISK_THRESHOLD", "90")
        )
    }

    for category, threshold in thresholds.items():

        value = metrics[category]

        if value >= threshold:

            create_incident(

                conn,

                device_id,

                category,

                f"High {category.upper()} utilization",

                f"Observed {value}% | "
                f"Threshold {threshold}%"

            )

        elif value <= threshold - 5:

            resolve_incident(

                conn,

                device_id,

                category

            )


def save_heartbeat(device_id, metrics):

    now = time.time()

    with closing(connect()) as conn, conn:

        result = conn.execute("""

            UPDATE devices

            SET hostname = ?,

                os = ?,

                last_seen = ?,

                cpu = ?,

                ram = ?,

                disk = ?,

                uptime = ?

            WHERE id = ?

            AND active = 1

        """, (

            metrics["hostname"],

            metrics["os"],

            now,

            metrics["cpu"],

            metrics["ram"],

            metrics["disk"],

            metrics["uptime"],

            device_id

        ))

        if result.rowcount != 1:

            return False

        conn.execute("""

            INSERT INTO device_metrics (
                device_id,
                timestamp,
                cpu,
                ram,
                disk,
                uptime
            )

            VALUES (?, ?, ?, ?, ?, ?)

        """, (

            device_id,

            now,

            metrics["cpu"],

            metrics["ram"],

            metrics["disk"],

            metrics["uptime"]

        ))

        resolve_incident(

            conn,

            device_id,

            "offline"

        )

        evaluate_metrics(

            conn,

            device_id,

            metrics

        )

    return True


def check_offline_devices():

    now = time.time()

    with closing(connect()) as conn, conn:

        rows = conn.execute("""

            SELECT id, name, last_seen

            FROM devices

            WHERE active = 1

            AND last_seen IS NOT NULL

            AND last_seen < ?

        """, (

            now - OFFLINE_SECONDS,

        )).fetchall()

        for row in rows:

            create_incident(

                conn,

                row["id"],

                "offline",

                "Device heartbeat unavailable",

                f"No heartbeat received from "
                f"{row['name']} for over "
                f"{OFFLINE_SECONDS} seconds."

            )

        conn.execute("""

            DELETE FROM device_metrics

            WHERE timestamp < ?

        """, (

            now - RETENTION_DAYS * 86400,

        ))


def list_devices():

    now = time.time()

    with closing(connect()) as conn:

        rows = conn.execute("""

            SELECT
                id,
                name,
                hostname,
                os,
                active,
                created,
                last_seen,
                cpu,
                ram,
                disk,
                uptime

            FROM devices

            ORDER BY created DESC

        """).fetchall()

    devices = []

    for row in rows:

        device = dict(row)

        if not device["active"]:

            device["status"] = "Disabled"

        elif device["last_seen"] is None:

            device["status"] = "Pending"

        elif (
            now - device["last_seen"]
            > OFFLINE_SECONDS
        ):

            device["status"] = "Offline"

        else:

            device["status"] = "Online"

        devices.append(device)

    return devices


def device_history(device_id, hours=24):

    start = time.time() - hours * 3600

    bucket = max(15, hours * 3600 // 500)

    with closing(connect()) as conn:

        rows = conn.execute("""

            SELECT
                MIN(timestamp) AS timestamp,

                ROUND(CAST(AVG(cpu) AS NUMERIC), 2) AS cpu,

                ROUND(CAST(AVG(ram) AS NUMERIC), 2) AS ram,

                ROUND(CAST(AVG(disk) AS NUMERIC), 2) AS disk,

                COUNT(*) AS samples

            FROM device_metrics

            WHERE device_id = ?

            AND timestamp >= ?

            GROUP BY FLOOR(timestamp / ?)

            ORDER BY timestamp

        """, (

            device_id,

            start,

            bucket

        )).fetchall()

    return [dict(row) for row in rows]


def list_device_incidents():

    with closing(connect()) as conn:

        rows = conn.execute("""

            SELECT

                device_incidents.*,

                devices.name AS device_name

            FROM device_incidents

            JOIN devices

            ON devices.id =
               device_incidents.device_id

            ORDER BY device_incidents.created DESC

            LIMIT 200

        """).fetchall()

    return [dict(row) for row in rows]


def disable_device(device_id):

    with closing(connect()) as conn, conn:

        result = conn.execute("""

            UPDATE devices

            SET active = 0

            WHERE id = ?

            AND active = 1

        """, (device_id,))

        return result.rowcount == 1
