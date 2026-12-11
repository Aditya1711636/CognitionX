
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from backup import backup_database


class BackupTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="cognitionx_backup_test_"
        )

        self.root = Path(self.temp.name)
        self.db_path = self.root / "client_a.sqlite3"
        self.backup_dir = self.root / "backups"

        # Create the sample database and close it explicitly.
        with closing(
            sqlite3.connect(str(self.db_path))
        ) as conn:
            conn.execute("""
                CREATE TABLE leads (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL
                )
            """)

            conn.execute(
                "INSERT INTO leads (name, status) VALUES (?, ?)",
                ("Test Lead", "Needs review"),
            )

            conn.commit()

    def tearDown(self):
        # All connections should be closed before cleanup.
        if hasattr(self, "temp"):
            self.temp.cleanup()

    def test_backup_preserves_database_records(self):
        backup_path = backup_database(
            self.db_path,
            self.backup_dir,
        )

        self.assertTrue(backup_path.is_file())

        with closing(
            sqlite3.connect(str(backup_path))
        ) as conn:
            rows = conn.execute(
                "SELECT id, name, status FROM leads"
            ).fetchall()

            integrity = conn.execute(
                "PRAGMA integrity_check"
            ).fetchone()

        self.assertEqual(
            rows,
            [(1, "Test Lead", "Needs review")],
        )

        self.assertEqual(integrity, ("ok",))

    def test_backup_contains_expected_table(self):
        backup_path = backup_database(
            self.db_path,
            self.backup_dir,
        )

        with closing(
            sqlite3.connect(str(backup_path))
        ) as conn:
            tables = conn.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
            """).fetchall()

        self.assertIn(("leads",), tables)

    def test_missing_database_raises_error(self):
        missing_db = self.root / "missing.sqlite3"

        with self.assertRaises(FileNotFoundError):
            backup_database(
                missing_db,
                self.backup_dir,
            )

    def test_backup_directory_is_created(self):
        backup_path = backup_database(
            self.db_path,
            self.root / "new_backups" / "nested",
        )

        self.assertTrue(backup_path.is_file())
        self.assertTrue(backup_path.parent.is_dir())


if __name__ == "__main__":
    unittest.main()
