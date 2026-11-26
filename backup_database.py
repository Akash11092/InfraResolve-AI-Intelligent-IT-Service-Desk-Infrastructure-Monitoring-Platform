
import sqlite3
from pathlib import Path
from datetime import datetime
from contextlib import closing


ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "incidents.db"
BACKUP_DIR = ROOT / "backups"


def backup_database():

    if not DATABASE.exists():
        raise FileNotFoundError(
            "incidents.db was not found"
        )

    BACKUP_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    destination = BACKUP_DIR / (
        f"resolveops_{timestamp}.db"
    )

    try:
        with closing(
            sqlite3.connect(DATABASE, timeout=30)
        ) as source:

            with closing(
                sqlite3.connect(destination)
            ) as target:

                source.backup(target)

                result = target.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]

                if result != "ok":
                    raise RuntimeError(
                        f"Backup integrity failed: {result}"
                    )

        print("=" * 50)
        print("ResolveOps AI - Database Backup")
        print("=" * 50)
        print("Status: SUCCESS")
        print("Integrity: OK")
        print(f"Backup: {destination}")
        print(
            f"Size: {destination.stat().st_size} bytes"
        )

    except Exception:
        destination.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    backup_database()
