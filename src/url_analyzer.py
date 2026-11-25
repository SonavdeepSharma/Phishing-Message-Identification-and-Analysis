
import re
import ipaddress
from urllib.parse import urlparse

# Category name and points
URL = "Suspicious URL"
URL_POINTS = 25

# Pattern for extracting URLs from text
URL_PATTERN = re.compile(
    r'(?:https?://|www\.)[^\s<>"\']+',
    re.IGNORECASE,
)

# Punctuation that may appear after a URL in a sentence
TRAILING_PUNCTUATION = ".,;:!?'\"]}"


def clean_domain(domain):
    """Clean and normalize a domain name."""
    if not isinstance(domain, str):
        return ""

    return domain.strip().lower().strip(".")


def remove_trailing_punctuation(url):
    """Remove punctuation that is not part of the URL."""
    while url and url[-1] in TRAILING_PUNCTUATION:
        url = url[:-1]

    # Remove unmatched closing parentheses
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]

    return url


def get_hostname(url):
    """Extract the hostname from a URL."""
    if not isinstance(url, str) or not url.strip():
        return ""

    # Add a scheme for URLs beginning with www.
    if url.lower().startswith("www."):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if hostname:
            return hostname.lower().strip(".")

    except ValueError:
        return ""

    return ""


def is_ip_address(host):
    """Check whether the hostname is an IP address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_same_or_subdomain(host, domain):
    """Check if a hostname matches the sender domain or is its subdomain."""
    return host == domain or host.endswith("." + domain)


def extract_urls(text):
    """Extract URLs from text and remove trailing punctuation."""
    if not isinstance(text, str):
        return []

    urls = []
    seen = set()

    for match in URL_PATTERN.findall(text):
        url = remove_trailing_punctuation(match)

        if not get_hostname(url):
            continue

        # Avoid reporting the same URL more than once
        key = url.lower()

        if key in seen:
            continue

        seen.add(key)
        urls.append(url)

    return urls


def find_url_findings(message_lower, sender_domain):
    """Detect IP-based URLs and URLs mismatching the sender domain."""
    sender = clean_domain(sender_domain)
    findings = []

    for url in extract_urls(message_lower):
        host = get_hostname(url)

        # IP-based URLs are suspicious
        if is_ip_address(host):
            reason = (
                f"The link '{url}' uses an IP address "
                f"('{host}') instead of a domain name."
            )

        # Compare the link domain with the sender's domain
        elif sender and not is_same_or_subdomain(host, sender):
            reason = (
                f"The link goes to '{host}', which does not belong "
                f"to the sender's domain '{sender}'."
            )

        else:
            # Matching domains are not flagged by this rule
            continue

        findings.append({
            "category": URL,
            "matched_text": url,
            "points": URL_POINTS,
            "reason": reason,
        })

    return findings
