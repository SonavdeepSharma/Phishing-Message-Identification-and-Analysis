import unittest

from src.risk_scoring import (
    calculate_score,
    PHISHING_THRESHOLD,
    MAX_SCORE,
)

from src.keyword_analyzer import (
    URGENCY,
    THREAT,
    SENSITIVE,
    PRIZE_PAYMENT_DELIVERY,
)

from src.url_analyzer import URL
from src.sender_analyzer import SENDER


def make_finding(category, points=0):
    return {
        "category": category,
        "matched_text": "test",
        "points": points,
        "reason": "Test finding",
    }


class TestRiskScoring(unittest.TestCase):

    def test_empty_findings(self):
        result = calculate_score([])
        self.assertEqual(result["score"], 0)
        self.assertFalse(result["sensitive_override"])

    def test_none_findings(self):
        result = calculate_score(None)
        self.assertEqual(result["score"], 0)

    def test_urgency_scores_15(self):
        result = calculate_score([make_finding(URGENCY)])
        self.assertEqual(result["score"], 15)

    def test_threat_scores_15(self):
        result = calculate_score([make_finding(THREAT)])
        self.assertEqual(result["score"], 15)

    def test_url_scores_25(self):
        result = calculate_score([make_finding(URL)])
        self.assertEqual(result["score"], 25)

    def test_sender_scores_10(self):
        result = calculate_score([make_finding(SENDER)])
        self.assertEqual(result["score"], 10)

    def test_prize_payment_scores_20(self):
        result = calculate_score(
            [make_finding(PRIZE_PAYMENT_DELIVERY)]
        )
        self.assertEqual(result["score"], 20)

    def test_sensitive_override(self):
        result = calculate_score([make_finding(SENSITIVE)])
        self.assertEqual(result["score"], PHISHING_THRESHOLD)
        self.assertTrue(result["sensitive_override"])

    def test_duplicate_category_counted_once(self):
        findings = [
            make_finding(URGENCY),
            make_finding(URGENCY),
            make_finding(URGENCY),
        ]
        result = calculate_score(findings)
        self.assertEqual(result["score"], 15)

    def test_unknown_category_ignored(self):
        result = calculate_score(
            [make_finding("Unknown Category", 999)]
        )
        self.assertEqual(result["score"], 0)

    def test_finding_points_are_not_trusted(self):
        result = calculate_score(
            [make_finding(URGENCY, 999)]
        )
        self.assertEqual(result["score"], 15)

    def test_non_dictionary_finding_ignored(self):
        result = calculate_score(
            [None, "invalid", 123, make_finding(URL)]
        )
        self.assertEqual(result["score"], 25)

    def test_multiple_categories(self):
        findings = [
            make_finding(URL),
            make_finding(URGENCY),
            make_finding(THREAT),
        ]
        result = calculate_score(findings)
        self.assertEqual(result["score"], 55)

    def test_all_categories_capped_at_100(self):
        findings = [
            make_finding(SENSITIVE),
            make_finding(URL),
            make_finding(THREAT),
            make_finding(URGENCY),
            make_finding(PRIZE_PAYMENT_DELIVERY),
            make_finding(SENDER),
        ]
        result = calculate_score(findings)
        self.assertEqual(result["score"], MAX_SCORE)

    def test_sensitive_override_flag_remains_true(self):
        findings = [
            make_finding(SENSITIVE),
            make_finding(URL),
            make_finding(THREAT),
            make_finding(URGENCY),
        ]
        result = calculate_score(findings)
        self.assertTrue(result["sensitive_override"])


if __name__ == "__main__":
    unittest.main()