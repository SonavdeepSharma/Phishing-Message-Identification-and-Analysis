import re

# Category names
URGENCY = "Urgency"
THREAT = "Threat"
SENSITIVE = "Sensitive Information"
PRIZE_PAYMENT_DELIVERY = "Prize/Payment/Delivery"

# Points assigned to each category
URGENCY_POINTS = 15
THREAT_POINTS = 15
SENSITIVE_POINTS = 35
PRIZE_PAYMENT_DELIVERY_POINTS = 20

# Suspicious urgency phrases
URGENCY_PHRASES = [
    "act immediately",
    "act now",
    "act quickly",
    "respond immediately",
    "within 24 hours",
    "within 48 hours",
    "within two hours",
    "expires today",
    "expires tonight",
    "urgent action required",
    "immediate action required",
    "last chance",
]

# Suspicious threat phrases
THREAT_PHRASES = [
    "account suspended",
    "account blocked",
    "account locked",
    "account terminated",
    "account will be suspended",
    "account will be disabled",
    "account will be locked",
    "account will be blocked",
    "account will be terminated",
    "account will be closed",
    "account is suspended",
    "account has been suspended",
    "account has been locked",
    "account has been blocked",
    "account has been terminated",
    "parcel will be returned",
    "lose access",
    "losing access",
]

# Suspicious prize, payment and delivery phrases
PRIZE_PAYMENT_DELIVERY_PHRASES = [
    "you have won",
    "you've won",
    "claim your prize",
    "claim your reward",
    "claim your refund",
    "verify your refund",
    "refund pending",
    "redelivery fee",
    "delivery fee",
    "pay the fee",
    "package is on hold",
    "parcel is on hold",
]

# Verbs that indicate a request for information
REQUEST_VERBS = {
    "enter", "provide", "share", "send", "reply", "confirm",
    "submit", "verify", "type", "give", "disclose", "update",
    "input", "respond", "forward", "tell", "supply",
}

# Sensitive information terms
SENSITIVE_TERMS = [
    "password",
    "passcode",
    "pin",
    "otp",
    "one-time code",
    "verification code",
    "security code",
    "cvv",
    "credentials",
    "login details",
    "card number",
    "card details",
    "bank account number",
    "bank details",
    "banking details",
]

# Words indicating a negated request or warning
NEGATION_WORDS = {
    "not", "never", "no", "don't", "won't", "nobody",
}

# Number of words checked before a sensitive term
REQUEST_WINDOW = 8


def normalize_text(text):
    """Clean and lowercase text."""
    if not isinstance(text, str):
        return ""

    return " ".join(text.split()).lower()


def phrase_pattern(phrase):
    """Create a whole-word pattern for matching a phrase."""
    return r"\b" + re.escape(phrase) + r"s?\b"


def add_finding(findings, seen, category, matched_text, points, reason):
    """Add a finding only if it has not already been detected."""
    key = (category, matched_text)

    if key in seen:
        return

    seen.add(key)

    findings.append({
        "category": category,
        "matched_text": matched_text,
        "points": points,
        "reason": reason,
    })


def find_phrase_matches(text, phrases, category, points, findings, seen):
    """Find suspicious phrases in the given text."""
    for phrase in phrases:
        pattern = phrase_pattern(phrase)

        if re.search(pattern, text):
            add_finding(
                findings,
                seen,
                category,
                phrase,
                points,
                f"Contains the {category.lower()} phrase '{phrase}'.",
            )


def words_before_in_sentence(text, position):
    """Get the words before a sensitive term in the same sentence."""
    before = text[:position]

    last_stop = max(
        before.rfind("."),
        before.rfind("!"),
        before.rfind("?"),
    )

    sentence_part = before[last_stop + 1:]

    words = re.findall(r"[a-z']+", sentence_part)

    return words[-REQUEST_WINDOW:]


def last_verb_index(words):
    """Find the last request verb in the word list."""
    for index in range(len(words) - 1, -1, -1):
        if words[index] in REQUEST_VERBS:
            return index

    return None


def find_sensitive_requests(text, findings, seen):
    """Detect explicit requests for sensitive information."""
    for term in SENSITIVE_TERMS:
        pattern = phrase_pattern(term)

        for match in re.finditer(pattern, text):
            words = words_before_in_sentence(text, match.start())

            # Ignore warnings or negated requests
            if any(word in NEGATION_WORDS for word in words):
                continue

            verb_index = last_verb_index(words)

            # No request verb means it is only a mention
            if verb_index is None:
                continue

            request_phrase = " ".join(
                words[verb_index:] + [term]
            )

            add_finding(
                findings,
                seen,
                SENSITIVE,
                request_phrase,
                SENSITIVE_POINTS,
                f"Asks the reader to disclose {term}: "
                f"'{request_phrase}'.",
            )


def find_keyword_findings(subject_lower, message_lower):
    """
    Detect suspicious keyword phrases in the subject and message body.

    Returns a list of findings containing category, matched_text,
    points and reason.
    """
    findings = []
    seen = set()

    texts = [subject_lower, message_lower]

    for raw_text in texts:
        text = normalize_text(raw_text)

        # Detect urgency phrases
        find_phrase_matches(
            text,
            URGENCY_PHRASES,
            URGENCY,
            URGENCY_POINTS,
            findings,
            seen,
        )

        # Detect threat phrases
        find_phrase_matches(
            text,
            THREAT_PHRASES,
            THREAT,
            THREAT_POINTS,
            findings,
            seen,
        )

        # Detect prize, payment and delivery phrases
        find_phrase_matches(
            text,
            PRIZE_PAYMENT_DELIVERY_PHRASES,
            PRIZE_PAYMENT_DELIVERY,
            PRIZE_PAYMENT_DELIVERY_POINTS,
            findings,
            seen,
        )

        # Detect explicit requests for sensitive information
        find_sensitive_requests(
            text,
            findings,
            seen,
        )

    return findings