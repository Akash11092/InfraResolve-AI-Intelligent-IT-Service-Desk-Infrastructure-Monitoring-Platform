import os
import sqlite3
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SQLITE_PATH = PROJECT_ROOT / "incidents.db"

load_dotenv(PROJECT_ROOT / ".env")


def using_postgres():
    return bool(os.getenv("DATABASE_URL", "").strip())


class PostgresConnection:
    """Support the connection methods used by InfraResolve's SQL callers."""

    def __init__(self, connection):
        self._connection = connection

    def execute(self, sql, parameters=None):
        if parameters is None:
            return self._connection.execute(sql)

        # The current parameterized queries use ? only as bind markers.
        # Escape literal percent signs for Psycopg before converting them.
        sql = sql.replace("%", "%%").replace("?", "%s")
        return self._connection.execute(sql, parameters)

    def close(self):
        self._connection.close()

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return self._connection.__exit__(exc_type, exc_value, traceback)


def connect(sqlite_path=None):
    database_url = os.getenv("DATABASE_URL", "").strip()

    if database_url:
        import psycopg
        from psycopg.rows import dict_row

        connection = psycopg.connect(
            database_url,
            connect_timeout=10,
            row_factory=dict_row,
        )
        return PostgresConnection(connection)

    connection = sqlite3.connect(
        SQLITE_PATH if sqlite_path is None else sqlite_path,
        timeout=15,
    )
    connection.row_factory = sqlite3.Row
    return connection