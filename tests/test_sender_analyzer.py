import unittest
from src.sender_analyzer import SENDER, find_sender_findings


class TestSenderAnalyzer(unittest.TestCase):

    def test_suspicious_alert_word(self):
        findings = find_sender_findings("bank-alert.example")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], SENDER)

    def test_suspicious_payment_word(self):
        findings = find_sender_findings("staff-payment.example")
        self.assertEqual(len(findings), 1)

    def test_suspicious_account_word(self):
        findings = find_sender_findings("university-account-check.example")
        self.assertEqual(len(findings), 1)

    def test_legitimate_domain(self):
        findings = find_sender_findings("university.example")
        self.assertEqual(findings, [])

    def test_exact_word_matching(self):
        findings = find_sender_findings("accountancy.example")
        self.assertEqual(findings, [])

    def test_tld_does_not_trigger(self):
        findings = find_sender_findings("university.alert")
        self.assertEqual(findings, [])

    def test_multiple_keywords_only_one_finding(self):
        findings = find_sender_findings("login-verify-alert.example")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["points"], 10)

    def test_full_email_address(self):
        findings = find_sender_findings("user@login-alert.example")
        self.assertEqual(len(findings), 1)

    def test_empty_input(self):
        self.assertEqual(find_sender_findings(""), [])

    def test_none_input(self):
        self.assertEqual(find_sender_findings(None), [])

    def test_non_string_input(self):
        self.assertEqual(find_sender_findings(12345), [])

    def test_case_insensitive(self):
        findings = find_sender_findings("LOGIN-ALERT.example")
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()