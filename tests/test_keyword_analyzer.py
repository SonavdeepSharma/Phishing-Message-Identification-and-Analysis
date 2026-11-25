import unittest

from src.keyword_analyzer import find_keyword_findings


class TestKeywordAnalyzer(unittest.TestCase):

    def test_urgency_detection(self):
        findings = find_keyword_findings(
            "",
            "please act immediately"
        )
        self.assertTrue(any(
            f["category"] == "Urgency" for f in findings
        ))

    def test_threat_detection(self):
        findings = find_keyword_findings(
            "",
            "your account has been suspended"
        )
        self.assertTrue(any(
            f["category"] == "Threat" for f in findings
        ))

    def test_sensitive_request_detection(self):
        findings = find_keyword_findings(
            "",
            "please enter your password"
        )
        self.assertTrue(any(
            f["category"] == "Sensitive Information"
            for f in findings
        ))

    def test_negated_sensitive_request(self):
        findings = find_keyword_findings(
            "",
            "never share your OTP with anyone"
        )
        self.assertFalse(any(
            f["category"] == "Sensitive Information"
            for f in findings
        ))

    def test_prize_detection(self):
        findings = find_keyword_findings(
            "",
            "you have won a prize"
        )
        self.assertTrue(any(
            f["category"] == "Prize/Payment/Delivery"
            for f in findings
        ))

    def test_subject_detection(self):
        findings = find_keyword_findings(
            "act immediately",
            ""
        )
        self.assertTrue(any(
            f["category"] == "Urgency" for f in findings
        ))

    def test_legitimate_text(self):
        findings = find_keyword_findings(
            "meeting schedule",
            "the delivery schedule has been updated"
        )
        self.assertEqual(findings, [])

    def test_empty_input(self):
        findings = find_keyword_findings(None, None)
        self.assertEqual(findings, [])

    def test_duplicate_phrase(self):
        findings = find_keyword_findings(
            "act immediately",
            "please act immediately"
        )
        urgency_findings = [
            f for f in findings if f["category"] == "Urgency"
        ]
        self.assertEqual(len(urgency_findings), 1)


if __name__ == "__main__":
    unittest.main()