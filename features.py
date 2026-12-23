import re
from urllib.parse import urlparse

# Common words scammers use to create fake urgency
URGENCY_KEYWORDS = [
    "urgent", "immediately", "suspended", "blocked", "verify", "kyc",
    "update", "account", "otp", "bank", "prize", "won", "click here",
    "24 hours", "expire", "pan card", "electricity", "bill pending"
]

# Suspicious top-level domains often abused in phishing
SUSPICIOUS_TLDS = [".xyz", ".top", ".buzz", ".click", ".gq", ".tk", ".ml", ".cf", ".work"]


def extract_url_features(url: str):
    """
    Takes a URL string and returns:
    1. A list of numeric features (for the ML model)
    2. A list of human-readable reasons (for the frontend explanation)
    """
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.netloc.lower()
    path = parsed.path.lower()
    reasons = []

    # Feature 1: URL length
    url_length = len(url)
    if url_length > 75:
        reasons.append("URL is unusually long")

    # Feature 2: Hostname length
    hostname_length = len(hostname)

    # Feature 3: Number of dots (.)
    dot_count = hostname.count(".")
    if dot_count >= 4:
        reasons.append("Too many subdomains/dots in the link")

    # Feature 4: Presence of '@' symbol (used to hide real domain)
    has_at_symbol = 1 if "@" in url else 0
    if has_at_symbol:
        reasons.append("Contains '@' symbol which can disguise the real site")

    # Feature 5: Uses HTTPS
    uses_https = 1 if parsed.scheme == "https" else 0
    if not uses_https:
        reasons.append("Does not use secure HTTPS")

    # Feature 6: Uses an IP address instead of a domain name
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    has_ip = 1 if ip_pattern.match(hostname.split(":")[0]) else 0
    if has_ip:
        reasons.append("Uses a raw IP address instead of a proper domain name")

    # Feature 7: Number of hyphens (-) in hostname
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        reasons.append("Multiple hyphens in domain (common in fake/spoofed sites)")

    # Feature 8: Suspicious TLD
    has_suspicious_tld = 1 if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0
    if has_suspicious_tld:
        reasons.append("Uses a high-risk domain extension")

    # Feature 9: Suspicious keywords in URL
    suspicious_url_words = sum(1 for word in URGENCY_KEYWORDS if word in (hostname + path))
    if suspicious_url_words > 0:
        reasons.append("URL contains suspicious account/urgency keywords")

    # Feature order matters — must stay identical in train_model.py and app.py
    feature_vector = [
        url_length,
        hostname_length,
        dot_count,
        has_at_symbol,
        uses_https,
        has_ip,
        hyphen_count,
        has_suspicious_tld,
        suspicious_url_words,
    ]

    return feature_vector, reasons


def analyze_message_text(text: str):
    """Checks SMS/WhatsApp text for scam & urgency cues."""
    if not text:
        return 0, []

    lower_text = text.lower()
    matched = [word for word in URGENCY_KEYWORDS if word in lower_text]
    reasons = []

    if matched:
        reasons.append(f"Message uses urgency/scam keywords: {', '.join(matched[:4])}")

    # Bonus score (capped at 35) based on matched keywords
    bonus_score = min(len(matched) * 10, 35)
    return bonus_score, reasons


# Quick self-test when run directly
if __name__ == "__main__":
    test_url = "http://sbi-kyc-update-alert.xyz/login?verify=now"
    vec, why = extract_url_features(test_url)
    print("Features:", vec)
    print("Flags:", why)