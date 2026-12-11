import unittest

from lead_logic import DEFAULT_CONFIG, follow_up_draft, rule_based_analysis, validate_email


class LeadLogicTests(unittest.TestCase):
    def test_good_lead_gets_high_score(self):
        lead = {
            "full_name": "JORDAN LEE",
            "service_requested": "New website",
            "project_description": "We need a five-page website with service pages, a contact form, and a mobile-friendly design.",
            "budget_range": "$5,000–$10,000",
            "timeline": "Within 1 month",
            "website_url": "https://example.com",
        }
        result = rule_based_analysis(lead, DEFAULT_CONFIG)
        self.assertEqual(result["lead_score"], "high")
        self.assertIn("draft_body", result)
        self.assertIn("Jordan", result["draft_body"])

    def test_missing_budget_is_flagged(self):
        lead = {
            "full_name": "Morgan Patel",
            "service_requested": "Website redesign",
            "project_description": "We want to make our company website easier to use and more modern.",
            "budget_range": "Not sure yet",
            "timeline": "Not decided",
            "website_url": "",
        }
        result = rule_based_analysis(lead, DEFAULT_CONFIG)
        self.assertIn("budget range", result["missing_information"])
        self.assertIn("desired timeline", result["missing_information"])

    def test_follow_up_draft_is_non_promissory(self):
        subject, body = follow_up_draft({"full_name": "Taylor", "service_requested": "Landing page"}, DEFAULT_CONFIG)
        self.assertIn("Following up", subject)
        self.assertIn("no problem at all", body)
        self.assertIn("review this draft", body)

    def test_email_syntax_check(self):
        self.assertTrue(validate_email("person@example.com"))
        self.assertFalse(validate_email("not-an-email"))


if __name__ == "__main__":
    unittest.main()
