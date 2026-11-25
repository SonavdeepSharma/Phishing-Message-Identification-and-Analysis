"""
email_classifier.py

Runs all phishing detection analyzers on one email, combines
their findings, calculates the risk score, and assigns a label.

Classification:
0-29   -> Legitimate
30-59  -> Needs Review
60-100 -> Phishing

Only sender, subject, and message are used for detection.
Actual labels and suspicious indicators are ignored.
"""

from src.preprocessing import extract_domain, normalize_for_matching
from src.keyword_analyzer import find_keyword_findings
from src.url_analyzer import find_url_findings
from src.sender_analyzer import find_sender_findings
from src.risk_scoring import calculate_score, PHISHING_THRESHOLD


# Classification labels
LEGITIMATE = "Legitimate"
NEEDS_REVIEW = "Needs Review"
PHISHING = "Phishing"

# Review threshold
NEEDS_REVIEW_THRESHOLD = 30


def classify_score(score):
    """
    Convert a numerical risk score into a classification.

    0-29   -> Legitimate
    30-59  -> Needs Review
    60-100 -> Phishing
    """
    if score >= PHISHING_THRESHOLD:
        return PHISHING

    if score >= NEEDS_REVIEW_THRESHOLD:
        return NEEDS_REVIEW

    return LEGITIMATE


def analyze_email(email_dict):
    """
    Analyze one email using all detection modules.

    Uses only sender, subject, and message as detector inputs.

    Returns:
        score
        classification
        findings
        sensitive_override
    """

    # Handle invalid input safely
    if not isinstance(email_dict, dict):
        email_dict = {}

    # Extract the required fields
    sender = email_dict.get("sender", "")
    subject = email_dict.get("subject", "")
    message = email_dict.get("message", "")

    # Normalize text for matching
    subject_lower = normalize_for_matching(subject)
    message_lower = normalize_for_matching(message)

    # Extract the sender's domain
    sender_domain = extract_domain(sender)

    # Run the keyword analyzer
    findings = []
    findings.extend(
        find_keyword_findings(subject_lower, message_lower)
    )

    # Run the URL analyzer
    findings.extend(
        find_url_findings(message_lower, sender_domain)
    )

    # Run the sender analyzer
    findings.extend(
        find_sender_findings(sender_domain)
    )

    # Calculate the risk score
    scoring = calculate_score(findings)

    # Assign the classification
    classification = classify_score(scoring["score"])

    # Return the complete analysis
    return {
        "score": scoring["score"],
        "classification": classification,
        "findings": findings,
        "sensitive_override": scoring["sensitive_override"],
    }