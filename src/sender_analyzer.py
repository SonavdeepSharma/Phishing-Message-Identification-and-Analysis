"""
sender_analyzer.py

Looks at the sender's email domain and reports whether its name
contains words often used in fake account or security emails.

This is a weak supporting indicator only. A suspicious-looking
domain does not prove phishing and cannot classify an email alone.
"""

import re


# Category name and points
SENDER = "Suspicious Sender"
SENDER_POINTS = 10


# Suspicious words in sender domains
# Exact word matching is used to reduce false positives.
# "bank", "support" and "update" are intentionally excluded.
SUSPICIOUS_SENDER_WORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "alert",
    "banking",
    "payment",
}


# Characters that separate words in domains
# Example: bank-alert.example -> bank, alert
SEPARATOR_PATTERN = re.compile(r"[^a-z0-9]+")


def _clean_domain(sender_domain):
    """
    Convert the domain to lowercase and remove surrounding spaces.

    If a full email address is provided, extract the domain.
    Invalid or non-string inputs return an empty string.
    """
    if not isinstance(sender_domain, str):
        return ""

    domain = sender_domain.strip().lower()

    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]

    return domain.strip(".")


def _domain_words(domain):
    """
    Split the domain into words and ignore the final domain label.

    Example:
    bank-alert.example -> ["bank", "alert"]
    university-account.example -> ["university", "account"]
    """
    labels = domain.split(".")

    if len(labels) > 1:
        labels = labels[:-1]

    words = []

    for label in labels:
        for word in SEPARATOR_PATTERN.split(label):
            if word:
                words.append(word)

    return words


def find_sender_findings(sender_domain):
    """
    Check the sender domain for suspicious words.

    Returns at most one finding worth 10 points.
    Returns an empty list if no suspicious words are found.
    """
    domain = _clean_domain(sender_domain)

    if not domain:
        return []

    matched = []

    for word in _domain_words(domain):
        if word in SUSPICIOUS_SENDER_WORDS and word not in matched:
            matched.append(word)

    if not matched:
        return []

    words_text = ", ".join(f"'{word}'" for word in matched)

    finding = {
        "category": SENDER,
        "matched_text": ", ".join(matched),
        "points": SENDER_POINTS,
        "reason": (
            f"The sender domain '{domain}' contains the word(s) "
            f"{words_text}, which are often used in fake account "
            f"or security emails. On its own this is a weak warning."
        ),
    }

    return [finding]