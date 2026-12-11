import tempfile
import unittest
from pathlib import Path

from database import delete_all_leads, get_lead, get_leads, insert_lead, update_lead


class DatabaseTests(unittest.TestCase):
    def test_insert_update_and_delete(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Path(temp) / "test.sqlite3"
            record = {
                "id": "LP-UNITTEST1",
                "created_at": "2026-10-19T12:00:00+05:30",
                "full_name": "Jamie Doe",
                "email": "jamie@example.com",
                "lead_score": "medium",
                "missing_information": ["budget range"],
            }
            insert_lead(db, record)
            self.assertEqual(len(get_leads(db)), 1)
            saved = get_lead(db, "LP-UNITTEST1")
            self.assertEqual(saved["full_name"], "Jamie Doe")
            self.assertEqual(saved["missing_information"], '["budget range"]')
            self.assertTrue(update_lead(db, "LP-UNITTEST1", {
                "status": "Contacted", "do_not_contact": True,
                "company": "Example Studio", "website_url": "https://example.com",
            }))
            updated = get_lead(db, "LP-UNITTEST1")
            self.assertEqual(updated["status"], "Contacted")
            self.assertEqual(updated["do_not_contact"], 1)
            self.assertEqual(updated["company"], "Example Studio")
            self.assertEqual(updated["website_url"], "https://example.com")
            self.assertEqual(delete_all_leads(db), 1)
            self.assertEqual(get_leads(db), [])


if __name__ == "__main__":
    unittest.main()
