import time
import uuid
import secrets
import hashlib

from contextlib import closing

from backend.devices import connect, hash_token


ENROLLMENT_EXPIRY = 600


def initialize_enrollment():

    with closing(connect()) as conn, conn:

        conn.executescript("""

            CREATE TABLE IF NOT EXISTS device_enrollments (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                code_hash TEXT NOT NULL UNIQUE,
                created REAL NOT NULL,
                expires REAL NOT NULL,
                used INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS device_owners (
                device_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                enrolled REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_device_owner
            ON device_owners(username);

        """)


def hash_code(code):

    return hashlib.sha256(
        code.encode("utf-8")
    ).hexdigest()


def create_enrollment(username):

    initialize_enrollment()

    now = time.time()

    code = secrets.token_urlsafe(32)

    enrollment_id = uuid.uuid4().hex

    with closing(connect()) as conn, conn:

        conn.execute("BEGIN IMMEDIATE")

        conn.execute("""

            DELETE FROM device_enrollments

            WHERE expires < ?

        """, (now,))

        conn.execute("""

            UPDATE device_enrollments

            SET used = 1

            WHERE username = ?

            AND used = 0

        """, (username,))

        conn.execute("""

            INSERT INTO device_enrollments (
                id,
                username,
                code_hash,
                created,
                expires,
                used
            )

            VALUES (?, ?, ?, ?, ?, 0)

        """, (

            enrollment_id,
            username,
            hash_code(code),
            now,
            now + ENROLLMENT_EXPIRY

        ))

    return {

        "enrollment_code": code,

        "expires_in": ENROLLMENT_EXPIRY,

        "message": "Enrollment created successfully"

    }


def redeem_enrollment(code, hostname):

    initialize_enrollment()

    hostname = hostname.strip()

    if not hostname or len(hostname) > 100:

        raise ValueError("Invalid device name")

    now = time.time()

    device_id = "DEV-" + uuid.uuid4().hex[:16]

    token = secrets.token_urlsafe(48)

    with closing(connect()) as conn, conn:

        conn.execute("BEGIN IMMEDIATE")

        enrollment = conn.execute("""

            SELECT id, username

            FROM device_enrollments

            WHERE code_hash = ?

            AND used = 0

            AND expires > ?

        """, (

            hash_code(code),
            now

        )).fetchone()

        if enrollment is None:

            raise ValueError(
                "Enrollment code is invalid, "
                "expired or already used"
            )

        conn.execute("""

            UPDATE device_enrollments

            SET used = 1

            WHERE id = ?

        """, (enrollment["id"],))

        conn.execute("""

            INSERT INTO devices (
                id,
                name,
                token_hash,
                hostname,
                created
            )

            VALUES (?, ?, ?, ?, ?)

        """, (

            device_id,
            hostname,
            hash_token(token),
            hostname,
            now

        ))

        conn.execute("""

            INSERT INTO device_owners (
                device_id,
                username,
                enrolled
            )

            VALUES (?, ?, ?)

        """, (

            device_id,
            enrollment["username"],
            now

        ))

    return {

        "device_id": device_id,

        "device_token": token,

        "message": "Device enrolled successfully"

    }


def get_employee_devices(username):

    initialize_enrollment()

    with closing(connect()) as conn:

        rows = conn.execute("""

            SELECT

                devices.id,

                devices.name,

                devices.hostname,

                devices.os,

                devices.active,

                devices.last_seen,

                devices.cpu,

                devices.ram,

                devices.disk,

                devices.uptime

            FROM devices

            JOIN device_owners

            ON devices.id =
               device_owners.device_id

            WHERE device_owners.username = ?

            ORDER BY device_owners.enrolled DESC

        """, (username,)).fetchall()

    results = []

    now = time.time()

    for row in rows:

        device = dict(row)

        if not device["active"]:

            device["status"] = "Disabled"

        elif device["last_seen"] is None:

            device["status"] = "Pending"

        elif now - device["last_seen"] > 60:

            device["status"] = "Offline"

        else:

            device["status"] = "Online"

        results.append(device)

    return results