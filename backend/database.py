import os
import sqlite3
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQLITE_PATH = PROJECT_ROOT / "incidents.db"


def connect():
    """Open a connection to the configured database."""
    load_dotenv(PROJECT_ROOT / ".env")
    database_url = os.getenv("DATABASE_URL", "").strip()

    if database_url:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(
            database_url,
            connect_timeout=10,
            row_factory=dict_row,
        )

    connection = sqlite3.connect(SQLITE_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection