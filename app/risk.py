import re
from urllib.parse import parse_qsl, urlparse

from app.models import EnrichmentResult, ParsedEmail, RiskDecision


FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "proton.me",
    "protonmail.com",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
}

SUSPICIOUS_TLDS = {
    "click",
    "country",
    "gq",
    "info",
    "link",
    "live",
    "ml",
    "online",
    "review",
    "ru",
    "shop",
    "support",
    "tk",
    "top",
    "work",
    "xyz",
}

HIGH_RISK_EXTENSIONS = {
    ".html",
    ".htm",
    ".exe",
    ".js",
    ".vbs",
    ".scr",
    ".zip",
    ".iso",
    ".docm",
    ".xlsm",
}

BRANDS = {
    "microsoft": {
        "terms": {"microsoft", "office", "office365", "o365", "m365", "onedrive", "outlook", "teams"},
        "official_domains": {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com"},
        "lookalikes": {"micros0ft", "rnicrosoft", "microsoft-security", "m365-secure", "office365-alert"},
    },
    "google": {
        "terms": {"google", "gmail", "workspace", "drive"},
        "official_domains": {"google.com", "gmail.com", "googlemail.com"},
        "lookalikes": {"g00gle", "google-security", "workspace-alert"},
    },
    "banking": {
        "terms": {"bank", "payment", "card", "transaction"},
        "official_domains": set(),
        "lookalikes": {"secure-bank", "bank-alert", "payment-verify"},
    },
    "hr": {
        "terms": {"payroll", "salary", "benefits", "hr"},
        "official_domains": set(),
        "lookalikes": {"payroll-update", "hr-secure", "salary-verify"},
    },
}

CREDENTIAL_TERMS = {
    "authenticate",
    "credential",
    "login",
    "mfa",
    "password",
    "reset",
    "sign in",
    "verify",
}

URGENCY_TERMS = {
    "blocked",
    "expire",
    "expires",
    "immediate",
    "required",
    "suspended",
    "today",
    "urgent",
}

SENSITIVE_QUERY_KEYS = {
    "email",
    "login",
    "password",
    "token",
    "user",
    "username",
}


def assess_risk(parsed_email: ParsedEmail, enrichments: list[EnrichmentResult]) -> RiskDecision:
    score = 0
    reasons: list[str] = []
    body_text = f"{parsed_email.subject}\n{parsed_email.body}".lower()
    sender_domain = parsed_email.sender_domain.lower()
    url_hosts = [url_host(url) for url in parsed_email.urls]
    external_url_hosts = [host for host in url_hosts if host and host != sender_domain]

    for enrichment in enrichments:
        if enrichment.verdict == "malicious":
            score += max(45, enrichment.score)
            reasons.append(f"{enrichment.source} marked {enrichment.ioc} as malicious")
        elif enrichment.verdict == "suspicious":
            score += max(25, enrichment.score)
            reasons.append(f"{enrichment.source} marked {enrichment.ioc} as suspicious")
        elif enrichment.verdict == "submitted":
            score += 15
            reasons.append(f"{enrichment.ioc} was submitted to URLScan.io for inspection")

    mentioned_brands = detect_mentioned_brands(body_text, parsed_email.subject)
    impersonated_brands = detect_brand_impersonation(mentioned_brands, sender_domain, url_hosts)
    if impersonated_brands:
        score += brand_impersonation_score(impersonated_brands)
        reasons.append(
            "Brand impersonation detected for "
            + ", ".join(sorted(impersonated_brands))
            + f" using sender/link domains: {', '.join(sorted({sender_domain, *url_hosts}))}"
        )

    lookalike_domains = [domain for domain in {sender_domain, *url_hosts} if has_lookalike_pattern(domain)]
    if lookalike_domains:
        score += 22
        reasons.append("Lookalike or deceptive domain pattern detected: " + ", ".join(sorted(lookalike_domains)))

    credential_hits = sorted(term for term in CREDENTIAL_TERMS if term in body_text)
    urgency_hits = sorted(term for term in URGENCY_TERMS if term in body_text)
    if credential_hits:
        score += min(24, 8 + len(credential_hits) * 4)
        reasons.append("Credential-harvesting language detected: " + ", ".join(credential_hits[:8]))

    if urgency_hits:
        score += min(16, 4 + len(urgency_hits) * 3)
        reasons.append("Urgency or pressure language detected: " + ", ".join(urgency_hits[:8]))

    if credential_hits and parsed_email.urls:
        score += 12
        reasons.append("Credential request is paired with an external link")

    if external_url_hosts:
        score += 12
        reasons.append("Sender domain differs from link domain(s): " + ", ".join(sorted(set(external_url_hosts))))

    if parsed_email.attachments:
        score += 12
        reasons.append("Email contains attachment(s)")

    for attachment in parsed_email.attachments:
        lower_name = attachment.filename.lower()
        if attachment.risk_level == "HIGH":
            score += 25
            reasons.append(
                f"High-risk attachment detected: {attachment.filename} "
                + f"({'; '.join(attachment.risk_reasons)})"
            )
        elif attachment.risk_level == "MEDIUM":
            score += 14
            reasons.append(
                f"Suspicious attachment detected: {attachment.filename} "
                + f"({'; '.join(attachment.risk_reasons)})"
            )
        elif any(lower_name.endswith(ext) for ext in HIGH_RISK_EXTENSIONS):
            score += 18
            reasons.append(f"Attachment {attachment.filename} has a high-risk extension")

    for url in parsed_email.urls:
        parsed = urlparse(url)
        host = url_host(url)
        if host in SHORTENER_DOMAINS:
            score += 12
            reasons.append(f"URL shortener detected: {host}")
        if url.lower().startswith("http://"):
            score += 10
            reasons.append(f"Unencrypted HTTP URL detected: {url}")
        if contains_email_address(url):
            score += 10
            reasons.append(f"URL includes an email address as a tracking or targeting parameter: {url}")
        if has_sensitive_query(parsed):
            score += 8
            reasons.append(f"URL contains sensitive-looking query parameter(s): {url}")
        if host and domain_tld(host) in SUSPICIOUS_TLDS:
            score += 8
            reasons.append(f"URL uses a higher-risk TLD: {host}")

    keyword_count = len(parsed_email.suspicious_keywords)
    if keyword_count:
        keyword_score = min(14, keyword_count * 2)
        score += keyword_score
        reasons.append(
            "Suspicious phishing language detected: "
            + ", ".join(parsed_email.suspicious_keywords[:8])
        )

    if sender_domain in FREE_EMAIL_DOMAINS and mentioned_brands:
        score += 10
        reasons.append("Brand-themed message was sent from a free webmail domain")

    final_score = min(100, score)
    severity = "HIGH" if final_score >= 70 else "MEDIUM" if final_score >= 30 else "LOW"
    recommendation = recommendation_for(severity)

    if not reasons:
        reasons.append("No strong phishing indicators were detected")

    return RiskDecision(
        score=final_score,
        severity=severity,
        recommendation=recommendation,
        reasons=reasons,
    )


def recommendation_for(severity: str) -> str:
    if severity == "HIGH":
        return "Quarantine message, block IoCs, notify SOC, and create high-priority incident ticket."
    if severity == "MEDIUM":
        return "Create incident ticket and queue for analyst review. Block clearly suspicious IoCs."
    return "Log the report and monitor for repeated indicators."


def detect_mentioned_brands(body_text: str, subject: str) -> set[str]:
    haystack = f"{subject}\n{body_text}".lower()
    mentioned = set()
    for brand, config in BRANDS.items():
        if any(term in haystack for term in config["terms"]):
            mentioned.add(brand)
    return mentioned


def detect_brand_impersonation(mentioned_brands: set[str], sender_domain: str, url_hosts: list[str]) -> set[str]:
    domains = {sender_domain, *url_hosts}
    impersonated = set()
    for brand in mentioned_brands:
        config = BRANDS[brand]
        official_domains = config["official_domains"]
        lookalikes = config["lookalikes"]
        for domain in domains:
            if not domain:
                continue
            if official_domains and domain in official_domains:
                continue
            if any(hint in domain for hint in lookalikes):
                impersonated.add(brand)
            elif any(term in domain for term in config["terms"]) and domain not in official_domains:
                impersonated.add(brand)
    return impersonated


def brand_impersonation_score(impersonated_brands: set[str]) -> int:
    score = 0
    for brand in impersonated_brands:
        if brand in {"microsoft", "google", "banking"}:
            score += 30
        else:
            score += 12
    return min(36, score)


def has_lookalike_pattern(domain: str) -> bool:
    if not domain:
        return False
    labels = domain.split(".")
    primary = labels[0] if labels else domain
    return bool(
        re.search(r"[a-z][0-9][a-z]|[0-9][a-z]{2,}", primary)
        or "rnicrosoft" in domain
        or primary.count("-") >= 2
    )


def url_host(url: str) -> str:
    return urlparse(url).netloc.lower().split("@")[-1].split(":")[0]


def domain_tld(domain: str) -> str:
    pieces = domain.lower().split(".")
    return pieces[-1] if len(pieces) > 1 else ""


def contains_email_address(value: str) -> bool:
    return bool(re.search(r"[\w.\-+%]+@[\w.\-]+\.[A-Za-z]{2,}", value))


def has_sensitive_query(parsed_url) -> bool:
    query_keys = {key.lower() for key, _ in parse_qsl(parsed_url.query, keep_blank_values=True)}
    return bool(query_keys & SENSITIVE_QUERY_KEYS)
