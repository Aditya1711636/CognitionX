
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def backup_database(
    db_path: str | Path,
    backup_dir: str | Path,
) -> Path:
    source = Path(db_path).resolve()
    destination_dir = Path(backup_dir).resolve()

    if not source.is_file():
        raise FileNotFoundError(
            f"Database not found: {source}"
        )

    if destination_dir == source or source in destination_dir.parents:
        raise ValueError(
            "Backup directory must be outside the database file."
        )

    destination_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S%fZ"
    )

    backup_path = destination_dir / (
        f"{source.stem}_{timestamp}.sqlite3"
    )

    try:
        # Explicitly close both connections.
        with closing(sqlite3.connect(str(source))) as source_conn:
            with closing(
                sqlite3.connect(str(backup_path))
            ) as backup_conn:

                source_conn.backup(backup_conn)

                result = backup_conn.execute(
                    "PRAGMA integrity_check"
                ).fetchone()

                if not result or result[0] != "ok":
                    raise RuntimeError(
                        "Backup integrity check failed."
                    )

                backup_conn.commit()

        # Both connections are now closed.
        return backup_path

    except Exception:
        try:
            backup_path.unlink(missing_ok=True)
        except OSError:
            pass

        raise
