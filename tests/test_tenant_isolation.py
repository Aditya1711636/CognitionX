
import tempfile
import unittest
from pathlib import Path

from auth import create_client, tenant_db_path
from database import insert_lead, get_leads, get_lead, update_lead


class TenantIsolationTests(unittest.TestCase):

    def test_clients_cannot_access_each_others_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            auth_db = root / "auth.sqlite3"
            data_dir = root / "data"
            legacy_db = data_dir / "leadpilot.sqlite3"

            # Create two separate client accounts.
            tenant_a = create_client(
                auth_db, "a@example.com", "Agency A",
                "Strong-client-password-A123!"
            )
            tenant_b = create_client(
                auth_db, "b@example.com", "Agency B",
                "Strong-client-password-B123!"
            )

            # Resolve a separate database for each client.
            db_a = tenant_db_path(
                data_dir, tenant_a, legacy_db
            )
            db_b = tenant_db_path(
                data_dir, tenant_b, legacy_db
            )

            self.assertNotEqual(db_a, db_b)

            # Add a different fictional lead to each database.
            lead_a = {
                "id": "LEAD-A",
                "created_at": "2026-10-23T10:00:00",
                "full_name": "Client A Test Lead",
                "email": "lead-a@example.com",
                "company": "Agency A",
            }
            lead_b = {
                "id": "LEAD-B",
                "created_at": "2026-10-23T10:01:00",
                "full_name": "Client B Test Lead",
                "email": "lead-b@example.com",
                "company": "Agency B",
            }

            insert_lead(db_a, lead_a)
            insert_lead(db_b, lead_b)

            # Each database must return only its own lead.
            leads_a = get_leads(db_a)
            leads_b = get_leads(db_b)

            self.assertEqual(
                [lead["id"] for lead in leads_a], ["LEAD-A"]
            )
            self.assertEqual(
                [lead["id"] for lead in leads_b], ["LEAD-B"]
            )

            # A lead belonging to A must not exist in B.
            self.assertIsNone(get_lead(db_b, "LEAD-A"))

            # Attempting to update A's lead through B must fail.
            self.assertFalse(
                update_lead(
                    db_b, "LEAD-A",
                    {"status": "Closed"}
                )
            )

            # Confirm A's original record remains unchanged.
            self.assertEqual(
                get_lead(db_a, "LEAD-A")["status"],
                "Needs review"
            )


if __name__ == "__main__":
    unittest.main()
