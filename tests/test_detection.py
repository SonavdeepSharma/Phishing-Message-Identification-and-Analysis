"""
test_detection.py

Behaviour tests for the Phase 3 rule-based detection modules:
keyword_analyzer, url_analyzer, sender_analyzer, risk_scoring,
and email_classifier.

These tests were written BEFORE the detection code (test-first).
They describe what the detector should do, not how it does it.

Run from the project root with:
    python -m unittest discover -s tests -p "test_detection.py" -v
"""

import os
import sys
import unittest

# Make the src/ folder importable, the same way the Phase 2 tests do.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import keyword_analyzer as ka
import url_analyzer as ua
import sender_analyzer as sa
import risk_scoring as rs
import email_classifier as ec


def categories_of(findings):
    """Helper: return the set of category names found in a list of findings."""
    return {f["category"] for f in findings}


def run_keywords(message, subject=""):
    """Helper: run the keyword analyzer on raw text, lowercased as preprocessing does."""
    return ka.find_keyword_findings(subject.lower(), message.lower())


# ---------------------------------------------------------------------------
# 1. Keyword detection: positive cases for every category
# ---------------------------------------------------------------------------

class TestKeywordPositiveCases(unittest.TestCase):

    def test_urgency_within_24_hours_is_detected(self):
        findings = run_keywords("Please respond within 24 hours.")
        self.assertIn(ka.URGENCY, categories_of(findings))

    def test_urgency_act_immediately_is_detected(self):
        findings = run_keywords("Act immediately to keep your access.")
        self.assertIn(ka.URGENCY, categories_of(findings))

    def test_urgency_in_subject_is_detected(self):
        findings = run_keywords(
            message="This is a normal message.",
            subject="Act immediately"
        )
        self.assertIn(ka.URGENCY, categories_of(findings))

    def test_threat_account_will_be_disabled_is_detected(self):
        findings = run_keywords("Your account will be disabled soon.")
        self.assertIn(ka.THREAT, categories_of(findings))

    def test_threat_parcel_will_be_returned_is_detected(self):
        findings = run_keywords("The parcel will be returned to sender.")
        self.assertIn(ka.THREAT, categories_of(findings))

    def test_sensitive_request_enter_password_is_detected(self):
        findings = run_keywords("Please enter your password to continue.")
        self.assertIn(ka.SENSITIVE, categories_of(findings))

    def test_sensitive_request_enter_password_in_subject_is_detected(self):
        findings = run_keywords(
            message="Please review this notice.",
            subject="Enter your password"
        )
        self.assertIn(ka.SENSITIVE, categories_of(findings))

    def test_sensitive_request_reply_with_one_time_code_is_detected(self):
        findings = run_keywords("Reply with your one-time code to verify.")
        self.assertIn(ka.SENSITIVE, categories_of(findings))

    def test_sensitive_request_provide_card_details_is_detected(self):
        findings = run_keywords("Please provide your card details.")
        self.assertIn(ka.SENSITIVE, categories_of(findings))

    def test_prize_you_have_won_is_detected(self):
        findings = run_keywords("Congratulations, you have won a voucher!")
        self.assertIn(ka.PRIZE_PAYMENT_DELIVERY, categories_of(findings))

    def test_delivery_redelivery_fee_is_detected(self):
        findings = run_keywords("Pay the redelivery fee to receive your parcel.")
        self.assertIn(ka.PRIZE_PAYMENT_DELIVERY, categories_of(findings))

    def test_findings_have_required_keys(self):
        findings = run_keywords("Act immediately or your account will be disabled.")
        self.assertTrue(findings, "expected at least one finding")
        for finding in findings:
            for key in ("category", "matched_text", "points", "reason"):
                self.assertIn(key, finding)

    def test_matched_text_is_the_phrase_found(self):
        findings = run_keywords("Please act immediately.")
        matched = [
            f["matched_text"]
            for f in findings
            if f["category"] == ka.URGENCY
        ]
        self.assertIn("act immediately", matched)


# ---------------------------------------------------------------------------
# 2. Keyword detection: negative cases (normal mail must not be flagged)
# ---------------------------------------------------------------------------

class TestKeywordNegativeCases(unittest.TestCase):

    def test_legitimate_library_reminder_has_no_threat(self):
        message = (
            "This is a reminder that the book issued to your library "
            "account is due next Monday."
        )
        self.assertNotIn(ka.THREAT, categories_of(run_keywords(message)))

    def test_legitimate_password_changed_is_not_sensitive(self):
        message = "Your password was changed successfully. No action is needed."
        self.assertNotIn(ka.SENSITIVE, categories_of(run_keywords(message)))

    def test_never_share_otp_is_not_sensitive(self):
        message = "For your security, never share your OTP with anyone."
        self.assertNotIn(ka.SENSITIVE, categories_of(run_keywords(message)))

    def test_do_not_share_password_is_not_sensitive(self):
        message = "Do not share your password with anyone."
        self.assertNotIn(ka.SENSITIVE, categories_of(run_keywords(message)))

    def test_shipping_is_not_pin(self):
        # Whole-word matching: "pin" must not match inside "shipping".
        message = "Your shipping details are confirmed for Monday."
        self.assertNotIn(ka.SENSITIVE, categories_of(run_keywords(message)))

    def test_pinpoint_is_not_pin(self):
        message = "The map will pinpoint the lecture hall location."
        self.assertNotIn(ka.SENSITIVE, categories_of(run_keywords(message)))

    def test_bare_urgent_word_is_not_urgency(self):
        message = "Urgent meeting rooms are listed on the portal."
        self.assertNotIn(ka.URGENCY, categories_of(run_keywords(message)))

    def test_plain_delivery_word_is_not_a_scam(self):
        message = (
            "The delivery schedule has been updated on the university portal."
        )
        self.assertNotIn(
            ka.PRIZE_PAYMENT_DELIVERY,
            categories_of(run_keywords(message))
        )

    def test_empty_message_has_no_findings(self):
        self.assertEqual(run_keywords(""), [])


# ---------------------------------------------------------------------------
# 3. Sensitive-information request: context and override
# ---------------------------------------------------------------------------

class TestSensitiveRequestContext(unittest.TestCase):

    def test_request_verb_plus_sensitive_term_is_a_sensitive_request(self):
        findings = run_keywords("Please confirm your bank account number.")
        self.assertIn(ka.SENSITIVE, categories_of(findings))

    def test_bare_password_mention_is_not_a_request(self):
        findings = run_keywords("Your password expires in 90 days.")
        self.assertNotIn(ka.SENSITIVE, categories_of(findings))

    def test_negated_request_is_not_a_request(self):
        findings = run_keywords("We will never ask you to send your PIN.")
        self.assertNotIn(ka.SENSITIVE, categories_of(findings))

    def test_override_applies_for_real_sensitive_request(self):
        findings = run_keywords("please enter your password here")
        result = rs.calculate_score(findings)
        self.assertTrue(result["sensitive_override"])

    def test_override_does_not_apply_for_mention_only(self):
        findings = run_keywords("your password was changed successfully")
        result = rs.calculate_score(findings)
        self.assertFalse(result["sensitive_override"])

    def test_override_does_not_apply_for_never_share(self):
        findings = run_keywords("never share your otp with anyone")
        result = rs.calculate_score(findings)
        self.assertFalse(result["sensitive_override"])


class TestSensitiveOnlyEmailEndToEnd(unittest.TestCase):

    def test_sensitive_request_alone_is_classified_as_phishing(self):
        email = {
            "sender": "support@university.example",
            "subject": "Identity check",
            "message": (
                "Please reply with your one-time code "
                "so we can confirm your identity."
            ),
        }
        result = ec.analyze_email(email)
        self.assertGreaterEqual(result["score"], 60)
        self.assertEqual(result["classification"], "Phishing")

    def test_sensitive_only_email_reports_a_sensitive_finding(self):
        email = {
            "sender": "support@university.example",
            "subject": "Identity check",
            "message": (
                "Please reply with your one-time code "
                "so we can confirm your identity."
            ),
        }
        result = ec.analyze_email(email)
        self.assertIn(ka.SENSITIVE, categories_of(result["findings"]))


# ---------------------------------------------------------------------------
# 4. Text normalization inside keyword matching
# ---------------------------------------------------------------------------

class TestNormalization(unittest.TestCase):

    def test_uppercase_phrase_is_matched_after_lowercasing(self):
        findings = run_keywords("ACT IMMEDIATELY OR LOSE ACCESS")
        self.assertIn(ka.URGENCY, categories_of(findings))

    def test_phrase_split_by_line_break_is_matched(self):
        # preprocessing turns line breaks into spaces before matching.
        message = "Please act\nimmediately to keep access."
        cleaned = " ".join(message.split()).lower()
        findings = ka.find_keyword_findings("", cleaned)
        self.assertIn(ka.URGENCY, categories_of(findings))

    def test_extra_spaces_do_not_break_matching(self):
        cleaned = " ".join("act    immediately".split()).lower()
        findings = ka.find_keyword_findings("", cleaned)
        self.assertIn(ka.URGENCY, categories_of(findings))


# ---------------------------------------------------------------------------
# 5. Double-counting and duplicate phrases
# ---------------------------------------------------------------------------

class TestDoubleCounting(unittest.TestCase):

    def test_same_phrase_twice_counts_category_once(self):
        message = "Act immediately. Please act immediately."
        result = rs.calculate_score(run_keywords(message))
        self.assertEqual(result["score"], ka.URGENCY_POINTS)

    def test_two_phrases_same_category_count_once(self):
        message = "Act immediately and respond within 24 hours."
        result = rs.calculate_score(run_keywords(message))
        self.assertEqual(result["score"], ka.URGENCY_POINTS)

    def test_category_points_are_per_category_not_per_phrase(self):
        findings = run_keywords("Act immediately. Respond within 24 hours.")
        urgency = [
            f for f in findings
            if f["category"] == ka.URGENCY
        ]
        self.assertGreaterEqual(len(urgency), 2)
        self.assertEqual(
            rs.calculate_score(findings)["score"],
            ka.URGENCY_POINTS
        )


# ---------------------------------------------------------------------------
# 6. URL extraction, domain mismatch, IP-address URLs, edge cases
# ---------------------------------------------------------------------------

class TestUrlExtraction(unittest.TestCase):

    def test_extracts_https_url(self):
        urls = ua.extract_urls("Visit https://secure-login.example/verify now.")
        self.assertEqual(
            urls,
            ["https://secure-login.example/verify"]
        )

    def test_extracts_www_url(self):
        urls = ua.extract_urls("Go to www.parcel-track.example today.")
        self.assertEqual(len(urls), 1)

    def test_no_url_returns_empty_list(self):
        self.assertEqual(ua.extract_urls("No links in this message."), [])

    def test_empty_text_returns_empty_list(self):
        self.assertEqual(ua.extract_urls(""), [])

    def test_trailing_full_stop_is_not_part_of_the_url(self):
        urls = ua.extract_urls("Log in at https://example.com/login.")
        self.assertEqual(urls, ["https://example.com/login"])

    def test_trailing_comma_and_bracket_are_not_part_of_the_url(self):
        urls = ua.extract_urls("Open (https://example.com/login), then continue.")
        self.assertEqual(urls, ["https://example.com/login"])

    def test_multiple_urls_are_all_extracted(self):
        message = "See https://first.example/a and https://second.example/b."
        urls = ua.extract_urls(message)
        self.assertEqual(
            urls,
            ["https://first.example/a", "https://second.example/b"]
        )


class TestUrlFindings(unittest.TestCase):

    def test_domain_mismatch_is_flagged(self):
        message = "Log in at https://secure-login.example/verify"
        findings = ua.find_url_findings(message, "bank-alert.example")
        self.assertIn(ua.URL, categories_of(findings))

    def test_matching_domain_is_not_flagged(self):
        message = "Read more at https://university.example/timetable"
        findings = ua.find_url_findings(message, "university.example")
        self.assertNotIn(ua.URL, categories_of(findings))

    def test_subdomain_of_sender_domain_is_not_flagged(self):
        message = "See https://portal.university.example/timetable"
        findings = ua.find_url_findings(message, "university.example")
        self.assertNotIn(ua.URL, categories_of(findings))

    def test_lookalike_domain_is_flagged(self):
        message = "Sign in at https://university-login.example/portal"
        findings = ua.find_url_findings(message, "university.example")
        self.assertIn(ua.URL, categories_of(findings))

    def test_domain_comparison_ignores_case_in_the_url(self):
        message = "See https://UNIVERSITY.example/timetable"
        findings = ua.find_url_findings(message, "university.example")
        self.assertNotIn(ua.URL, categories_of(findings))

    def test_domain_comparison_ignores_case_in_the_sender_domain(self):
        message = "See https://university.example/timetable"
        findings = ua.find_url_findings(message, "University.Example")
        self.assertNotIn(ua.URL, categories_of(findings))

    def test_ip_address_url_is_flagged(self):
        message = "Verify at http://192.168.10.5/login"
        findings = ua.find_url_findings(message, "bank-alert.example")
        self.assertIn(ua.URL, categories_of(findings))

    def test_url_finding_is_supporting_only(self):
        message = "Read the notice at https://secure-login.example/notice"
        result = rs.calculate_score(
            ua.find_url_findings(message, "bank-alert.example")
        )
        self.assertLess(result["score"], rs.PHISHING_THRESHOLD)

    def test_url_mismatch_alone_is_not_classified_as_phishing(self):
        email = {
            "sender": "library@university.example",
            "subject": "Notice",
            "message": "Read the notice at https://secure-login.example/notice",
        }
        result = ec.analyze_email(email)
        self.assertNotEqual(result["classification"], "Phishing")

    def test_no_url_means_no_url_finding(self):
        findings = ua.find_url_findings(
            "Please read the notice.",
            "bank-alert.example"
        )
        self.assertEqual(findings, [])

    def test_empty_sender_domain_does_not_crash(self):
        findings = ua.find_url_findings("Visit https://example.org/x", "")
        self.assertIsInstance(findings, list)


# ---------------------------------------------------------------------------
# 7. Sender-domain pattern detection
# ---------------------------------------------------------------------------

class TestSenderPatterns(unittest.TestCase):

    def test_alert_in_domain_is_flagged(self):
        findings = sa.find_sender_findings("bank-alert.example")
        self.assertIn(sa.SENDER, categories_of(findings))

    def test_payment_in_domain_is_flagged(self):
        findings = sa.find_sender_findings("staff-payment.example")
        self.assertIn(sa.SENDER, categories_of(findings))

    def test_plain_university_domain_is_not_flagged(self):
        findings = sa.find_sender_findings("university.example")
        self.assertNotIn(sa.SENDER, categories_of(findings))

    def test_sender_finding_alone_scores_only_sender_points(self):
        result = rs.calculate_score(
            sa.find_sender_findings("bank-alert.example")
        )
        self.assertEqual(result["score"], sa.SENDER_POINTS)

    def test_empty_domain_has_no_sender_finding(self):
        self.assertEqual(sa.find_sender_findings(""), [])


# ---------------------------------------------------------------------------
# 8. Empty and missing inputs
# ---------------------------------------------------------------------------

class TestMissingInputs(unittest.TestCase):

    def test_empty_inputs_score_zero_and_legitimate(self):
        result = ec.analyze_email({
            "sender": "",
            "subject": "",
            "message": ""
        })
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["classification"], "Legitimate")

    def test_empty_sender_value_does_not_crash(self):
        result = ec.analyze_email({
            "sender": "",
            "subject": "Hello",
            "message": "Hi."
        })
        self.assertIsInstance(result["findings"], list)

    def test_sender_key_missing_from_dictionary_does_not_crash(self):
        result = ec.analyze_email({
            "subject": "Hello",
            "message": "Hi."
        })
        self.assertIsInstance(result["findings"], list)

    def test_sender_key_missing_produces_no_sender_finding(self):
        result = ec.analyze_email({
            "subject": "Hello",
            "message": "Hi."
        })
        self.assertNotIn(sa.SENDER, categories_of(result["findings"]))

    def test_empty_findings_list_scores_zero(self):
        self.assertEqual(rs.calculate_score([])["score"], 0)


# ---------------------------------------------------------------------------
# 9. Score cap at 100
# ---------------------------------------------------------------------------

class TestScoreCap(unittest.TestCase):

    def test_score_never_exceeds_100(self):
        message = (
            "Act immediately. Your account will be disabled. "
            "Enter your password. You have won a prize. "
            "Pay the redelivery fee."
        )
        result = rs.calculate_score(run_keywords(message))
        self.assertLessEqual(result["score"], 100)

    def test_all_categories_together_capped_at_100(self):
        findings = [
            {
                "category": ka.URGENCY,
                "matched_text": "x",
                "points": ka.URGENCY_POINTS,
                "reason": "r"
            },
            {
                "category": ka.THREAT,
                "matched_text": "x",
                "points": ka.THREAT_POINTS,
                "reason": "r"
            },
            {
                "category": ka.SENSITIVE,
                "matched_text": "x",
                "points": ka.SENSITIVE_POINTS,
                "reason": "r"
            },
            {
                "category": ka.PRIZE_PAYMENT_DELIVERY,
                "matched_text": "x",
                "points": ka.PRIZE_PAYMENT_DELIVERY_POINTS,
                "reason": "r"
            },
            {
                "category": ua.URL,
                "matched_text": "x",
                "points": ua.URL_POINTS,
                "reason": "r"
            },
            {
                "category": sa.SENDER,
                "matched_text": "x",
                "points": sa.SENDER_POINTS,
                "reason": "r"
            },
        ]
        self.assertEqual(rs.calculate_score(findings)["score"], 100)


# ---------------------------------------------------------------------------
# 10. Classification boundaries
# ---------------------------------------------------------------------------

class TestClassificationBoundaries(unittest.TestCase):

    def test_score_0_is_legitimate(self):
        self.assertEqual(ec.classify_score(0), "Legitimate")

    def test_score_29_is_legitimate(self):
        self.assertEqual(ec.classify_score(29), "Legitimate")

    def test_score_30_is_needs_review(self):
        self.assertEqual(ec.classify_score(30), "Needs Review")

    def test_score_59_is_needs_review(self):
        self.assertEqual(ec.classify_score(59), "Needs Review")

    def test_score_60_is_phishing(self):
        self.assertEqual(ec.classify_score(60), "Phishing")

    def test_score_100_is_phishing(self):
        self.assertEqual(ec.classify_score(100), "Phishing")


# ---------------------------------------------------------------------------
# 11. End-to-end analysis and explainable output
# ---------------------------------------------------------------------------

class TestEndToEnd(unittest.TestCase):

    def test_phishing_style_email_is_classified_phishing(self):
        email = {
            "sender": "security@bank-alert.example",
            "subject": "Urgent: unusual activity",
            "message": (
                "To prevent suspension, confirm your password and one-time "
                "code within 24 hours. Your account will be disabled otherwise."
            ),
        }
        result = ec.analyze_email(email)
        self.assertEqual(result["classification"], "Phishing")

    def test_legitimate_notice_is_not_phishing(self):
        email = {
            "sender": "library@university.example",
            "subject": "Library book return reminder",
            "message": (
                "This is a reminder that the book issued to your library "
                "account is due next Monday. Please contact the library desk."
            ),
        }
        result = ec.analyze_email(email)
        self.assertNotEqual(result["classification"], "Phishing")

    def test_legitimate_security_advice_is_not_phishing(self):
        email = {
            "sender": "security@university.example",
            "subject": "Security reminder",
            "message": "For your security, never share your OTP with anyone.",
        }
        result = ec.analyze_email(email)
        self.assertNotEqual(result["classification"], "Phishing")

    def test_result_contains_required_fields(self):
        result = ec.analyze_email({
            "sender": "a@b.example",
            "subject": "",
            "message": "Hi"
        })
        for key in ("score", "classification", "findings"):
            self.assertIn(key, result)

    def test_every_finding_has_a_reason(self):
        result = ec.analyze_email({
            "sender": "x@bank-alert.example",
            "subject": "",
            "message": "Act immediately or your account will be disabled.",
        })
        self.assertTrue(result["findings"])
        for finding in result["findings"]:
            self.assertTrue(finding["reason"])


# ---------------------------------------------------------------------------
# 12. Leakage guard
# ---------------------------------------------------------------------------

class TestNoLeakage(unittest.TestCase):

    def test_analyzers_ignore_suspicious_indicators_field(self):
        base = {
            "sender": "x@bank-alert.example",
            "subject": "",
            "message": "Act immediately."
        }
        annotated = dict(
            base,
            suspicious_indicators="Urgency; threat; password request"
        )
        self.assertEqual(
            ec.analyze_email(base)["score"],
            ec.analyze_email(annotated)["score"]
        )

    def test_analyzers_ignore_actual_label_field(self):
        base = {
            "sender": "x@bank-alert.example",
            "subject": "",
            "message": "Act immediately."
        }
        labelled = dict(base, actual_label="Phishing")
        self.assertEqual(
            ec.analyze_email(base)["findings"],
            ec.analyze_email(labelled)["findings"]
        )

    def test_same_result_whatever_the_answer_key_says(self):
        base = {
            "sender": "x@bank-alert.example",
            "subject": "",
            "message": "Act immediately."
        }
        as_phishing = dict(base, actual_label="Phishing")
        as_legitimate = dict(base, actual_label="Legitimate")
        self.assertEqual(
            ec.analyze_email(as_phishing)["classification"],
            ec.analyze_email(as_legitimate)["classification"]
        )


if __name__ == "__main__":
    unittest.main()