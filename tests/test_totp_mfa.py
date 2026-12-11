
import os
import tempfile
import unittest
from pathlib import Path

from auth import (
    _totp_code,
    auth_connect,
    authenticate,
    begin_totp_enrollment,
    confirm_totp_enrollment,
    create_admin,
    totp_status,
    verify_admin_totp,
)


class TestTotpMfa(unittest.TestCase):

    def setUp(self):
        os.environ["LEADPILOT_MFA_ENCRYPTION_KEY"] = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "auth.sqlite3"

        create_admin(
            self.db,
            "admin@example.test",
            "Strong-test-password-123!"
        )

        conn = auth_connect(self.db)
        try:
            self.user_id = conn.execute(
                "SELECT id FROM users WHERE email=?",
                ("admin@example.test",)
            ).fetchone()[0]
        finally:
            conn.close()

    def tearDown(self):
        self.temp.cleanup()

    def test_rfc_totp_vector(self):
        self.assertEqual(
            _totp_code(
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                59
            ),
            "287082"
        )

    def test_admin_enrollment_and_login(self):
        before = authenticate(
            self.db,
            "admin@example.test",
            "Strong-test-password-123!"
        )
        self.assertIsNotNone(before)
        self.assertFalse(before["totp_enabled"])

        secret = begin_totp_enrollment(self.db, self.user_id)

        self.assertFalse(
            totp_status(self.db, self.user_id)["enabled"]
        )

        code = _totp_code(secret)

        self.assertTrue(
            confirm_totp_enrollment(self.db, self.user_id, code)
        )

        self.assertTrue(
            totp_status(self.db, self.user_id)["enabled"]
        )

        self.assertTrue(
            verify_admin_totp(
                self.db, self.user_id, _totp_code(secret)
            )
        )

        after = authenticate(
            self.db,
            "admin@example.test",
            "Strong-test-password-123!"
        )
        self.assertTrue(after["totp_enabled"])

    def test_wrong_enrollment_code_does_not_enable_mfa(self):
        begin_totp_enrollment(self.db, self.user_id)

        self.assertFalse(
            confirm_totp_enrollment(
                self.db, self.user_id, "000000"
            )
        )

        self.assertFalse(
            totp_status(self.db, self.user_id)["enabled"]
        )

    def test_non_admin_cannot_enroll(self):
        with self.assertRaises(ValueError):
            begin_totp_enrollment(self.db, "not-a-user")

    def test_migration_preserves_existing_admin(self):
        conn = auth_connect(self.db)
        try:
            row = conn.execute(
                "SELECT email, password_hash, salt, role "
                "FROM users WHERE id=?",
                (self.user_id,)
            ).fetchone()

            columns = {
                r[1]
                for r in conn.execute("PRAGMA table_info(users)")
            }
        finally:
            conn.close()

        self.assertEqual(row["email"], "admin@example.test")
        self.assertEqual(row["role"], "admin")
        self.assertTrue(row["password_hash"])

        self.assertTrue({
            "totp_secret",
            "totp_pending_secret",
            "totp_enabled"
        }.issubset(columns))


if __name__ == "__main__":
    unittest.main()
