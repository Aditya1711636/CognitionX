
import tempfile
import unittest
from pathlib import Path

from auth import (
    authenticate,
    create_admin,
    create_client,
    tenant_db_path,
    tenant_settings_path,
    user_count,
)


class AuthTests(unittest.TestCase):

    def test_admin_and_client_authentication_and_tenant_separation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            auth_db = root / "auth.sqlite3"

            self.assertEqual(user_count(auth_db), 0)

            create_admin(
                auth_db,
                "admin@example.com",
                "Strong-admin-password-123!"
            )

            admin = authenticate(
                auth_db,
                "ADMIN@example.com",
                "Strong-admin-password-123!"
            )

            self.assertIsNotNone(admin)
            self.assertEqual(admin["role"], "admin")
            self.assertEqual(admin["tenant_id"], "owner")

            tenant_id = create_client(
                auth_db,
                "client@example.com",
                "Client Co",
                "Strong-client-password-123!"
            )

            client = authenticate(
                auth_db,
                "client@example.com",
                "Strong-client-password-123!"
            )

            self.assertIsNotNone(client)
            self.assertEqual(client["role"], "client")
            self.assertEqual(client["tenant_id"], tenant_id)
            self.assertEqual(client["must_change_password"], 1)

            owner_db = tenant_db_path(
                root / "data",
                "owner",
                root / "data" / "leadpilot.sqlite3"
            )

            client_db = tenant_db_path(
                root / "data",
                tenant_id,
                root / "data" / "leadpilot.sqlite3"
            )

            self.assertNotEqual(owner_db, client_db)

            owner_settings = tenant_settings_path(
                root / "data", "owner"
            )
            client_settings = tenant_settings_path(
                root / "data", tenant_id
            )

            self.assertNotEqual(owner_settings, client_settings)

    def test_wrong_password_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth_db = Path(tmp) / "auth.sqlite3"

            create_admin(
                auth_db,
                "admin@example.com",
                "Strong-admin-password-123!"
            )

            result = authenticate(
                auth_db,
                "admin@example.com",
                "wrong-password"
            )

            self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
