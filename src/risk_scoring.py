"""
risk_scoring.py

Combines detection findings into a risk score from 0 to 100.

Each category is counted once, regardless of how many findings
belong to it. The sensitive-information override ensures that
explicit requests for sensitive information reach at least 60.

The final classification is handled by email_classifier.py.
"""

from src.keyword_analyzer import (
    URGENCY,
    THREAT,
    SENSITIVE,
    PRIZE_PAYMENT_DELIVERY,
    URGENCY_POINTS,
    THREAT_POINTS,
    SENSITIVE_POINTS,
    PRIZE_PAYMENT_DELIVERY_POINTS,
)

from src.url_analyzer import URL, URL_POINTS
from src.sender_analyzer import SENDER, SENDER_POINTS


# Scoring settings
PHISHING_THRESHOLD = 60
MAX_SCORE = 100


# Each category contributes only once
CATEGORY_WEIGHTS = {
    SENSITIVE: SENSITIVE_POINTS,
    URL: URL_POINTS,
    THREAT: THREAT_POINTS,
    URGENCY: URGENCY_POINTS,
    PRIZE_PAYMENT_DELIVERY: PRIZE_PAYMENT_DELIVERY_POINTS,
    SENDER: SENDER_POINTS,
}


def _categories_found(findings):
    """
    Collect all known categories from the findings.

    Duplicate categories are automatically removed using a set.
    Invalid findings and unknown categories are ignored.
    """
    categories = set()

    if not findings:
        return categories

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        category = finding.get("category")

        if isinstance(category, str) and category in CATEGORY_WEIGHTS:
            categories.add(category)

    return categories


def calculate_score(findings):
    """
    Calculate the final risk score.

    Returns:
        {
            "score": integer between 0 and 100,
            "sensitive_override": Boolean
        }
    """

    # Step 1: Collect unique detection categories
    categories = _categories_found(findings)

    # Step 2: Add the weight of each category once
    score = sum(
        CATEGORY_WEIGHTS[category]
        for category in categories
    )

    # Step 3: Apply sensitive-information override
    sensitive_override = SENSITIVE in categories

    if sensitive_override:
        score = max(score, PHISHING_THRESHOLD)

    # Step 4: Keep score within 0-100
    score = min(score, MAX_SCORE)

    return {
        "score": score,
        "sensitive_override": sensitive_override,
    }