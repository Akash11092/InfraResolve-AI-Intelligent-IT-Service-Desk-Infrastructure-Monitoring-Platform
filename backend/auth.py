
import sqlite3
from psycopg.errors import UniqueViolation
from backend.database import connect as open_database
from backend.database import using_postgres
import secrets
import hashlib
import time
import getpass

from pathlib import Path
from contextlib import closing

from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError
)


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "incidents.db"

SESSION_DURATION = 8 * 60 * 60

ROLES = {"admin", "engineer", "employee"}

hasher = PasswordHasher()


def connect():
    return open_database(DB)


def initialize_auth():
    if using_postgres():
        return

    with closing(connect()) as conn, conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                active INTEGER DEFAULT 1,
                created REAL NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires REAL NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ticket_owners (
                ticket_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL
            )
        """)


def create_user(username, password, role):

    username = username.strip().lower()

    if not username or len(username) > 80:
        raise ValueError("Invalid username")

    if role not in ROLES:
        raise ValueError("Invalid role")

    if len(password) < 12:
        raise ValueError(
            "Password must contain at least 12 characters"
        )

    if len(password) > 128:
        raise ValueError("Password too long")

    password_hash = hasher.hash(password)

    with closing(connect()) as conn, conn:

        conn.execute("""
            INSERT INTO users (
                username,
                password_hash,
                role,
                created
            )
            VALUES (?, ?, ?, ?)
        """, (
            username,
            password_hash,
            role,
            time.time()
        ))


def authenticate(username, password):

    if len(password) > 128:
        return None

    with closing(connect()) as conn:

        user = conn.execute("""
            SELECT * FROM users
            WHERE username = ?
            AND active = 1
        """, (
            username.strip().lower(),
        )).fetchone()

    if not user:
        return None

    try:

        hasher.verify(
            user["password_hash"],
            password
        )

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError
    ):

        return None

    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"]
    }


def hash_token(token):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_session(user_id):

    token = secrets.token_urlsafe(48)

    with closing(connect()) as conn, conn:

        conn.execute("""
            DELETE FROM sessions
            WHERE expires <= ?
        """, (time.time(),))

        conn.execute("""
            INSERT INTO sessions
            VALUES (?, ?, ?)
        """, (
            hash_token(token),
            user_id,
            time.time() + SESSION_DURATION
        ))

    return token


def get_session(token):

    if not token or len(token) > 200:
        return None

    with closing(connect()) as conn:

        user = conn.execute("""
            SELECT
                users.id,
                users.username,
                users.role
            FROM sessions
            JOIN users
            ON users.id = sessions.user_id
            WHERE sessions.token_hash = ?
            AND sessions.expires > ?
            AND users.active = 1
        """, (
            hash_token(token),
            time.time()
        )).fetchone()

    return dict(user) if user else None


def delete_session(token):

    if not token:
        return

    with closing(connect()) as conn, conn:

        conn.execute("""
            DELETE FROM sessions
            WHERE token_hash = ?
        """, (hash_token(token),))


def list_users():

    with closing(connect()) as conn:

        rows = conn.execute("""
            SELECT id, username, role, active, created
            FROM users
            ORDER BY id
        """).fetchall()

    return [dict(row) for row in rows]


if __name__ == "__main__":

    initialize_auth()

    print("ResolveOps AI - User Setup")

    username = input("Username: ").strip()

    role = input(
        "Role (admin/engineer/employee): "
    ).strip().lower()

    password = getpass.getpass("Password: ")

    confirm = getpass.getpass(
        "Confirm password: "
    )

    if password != confirm:

        print("Passwords do not match.")

    else:

        try:

            create_user(
                username,
                password,
                role
            )

            print("User created successfully.")

        except (
            ValueError,
            sqlite3.IntegrityError,
            UniqueViolation,
        ) as error:

            print("Unable to create user:", error)
