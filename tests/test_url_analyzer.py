
import unittest

from src.url_analyzer import (
    URL,
    extract_urls,
    find_url_findings,
)


class TestURLAnalyzer(unittest.TestCase):

    def test_extract_basic_url(self):
        urls = extract_urls("Visit https://example.com/login.")
        self.assertEqual(urls, ["https://example.com/login"])

    def test_remove_trailing_punctuation(self):
        urls = extract_urls(
            "Visit https://example.com/login, and continue."
        )
        self.assertEqual(urls, ["https://example.com/login"])

    def test_extract_multiple_urls(self):
        urls = extract_urls(
            "https://first.example/a and https://second.example/b."
        )
        self.assertEqual(len(urls), 2)

    def test_remove_unmatched_parenthesis(self):
        urls = extract_urls("(https://example.com/login)")
        self.assertEqual(urls, ["https://example.com/login"])

    def test_duplicate_urls(self):
        urls = extract_urls(
            "https://example.com/login https://example.com/login"
        )
        self.assertEqual(len(urls), 1)

    def test_matching_sender_domain(self):
        findings = find_url_findings(
            "https://university.example/login",
            "university.example"
        )
        self.assertEqual(findings, [])

    def test_matching_subdomain(self):
        findings = find_url_findings(
            "https://login.university.example/verify",
            "university.example"
        )
        self.assertEqual(findings, [])

    def test_domain_mismatch(self):
        findings = find_url_findings(
            "https://secure-login.example/verify",
            "university.example"
        )
        self.assertTrue(any(f["category"] == URL for f in findings))

    def test_lookalike_domain(self):
        findings = find_url_findings(
            "https://university-login.example",
            "university.example"
        )
        self.assertTrue(any(f["category"] == URL for f in findings))

    def test_ip_address_url(self):
        findings = find_url_findings(
            "http://192.168.10.5/login",
            "university.example"
        )
        self.assertTrue(any(f["category"] == URL for f in findings))

    def test_empty_sender_domain(self):
        findings = find_url_findings(
            "https://unrelated.example/login",
            ""
        )
        self.assertEqual(findings, [])

    def test_ip_detected_without_sender_domain(self):
        findings = find_url_findings(
            "http://192.168.10.5/login",
            None
        )
        self.assertTrue(any(f["category"] == URL for f in findings))

    def test_empty_input(self):
        self.assertEqual(extract_urls(None), [])
        self.assertEqual(find_url_findings(None, None), [])

    def test_matching_domain_case_insensitive(self):
        findings = find_url_findings(
            "https://UNIVERSITY.example/timetable",
            "University.Example"
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
