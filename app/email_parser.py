import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path
from urllib.parse import urlparse

from app.models import EmailArtifact, ParsedEmail


URL_PATTERN = re.compile(r"https?://[^\s<>'\")\]]+", re.IGNORECASE)
EMAIL_PATTERN = re.compile(r"[\w.\-+%]+@[\w.\-]+\.[A-Za-z]{2,}")
SUSPICIOUS_KEYWORDS = [
    "verify",
    "password",
    "reset",
    "urgent",
    "invoice",
    "payment",
    "suspended",
    "login",
    "credential",
    "account",
    "security alert",
    "mfa",
    "authenticate",
]

HIGH_RISK_ATTACHMENT_EXTENSIONS = {
    ".exe": "Executable file can run code directly",
    ".js": "JavaScript file can execute scripts",
    ".vbs": "VBScript file can execute scripts",
    ".scr": "Screensaver executable can run code",
    ".docm": "Macro-enabled Word document",
    ".xlsm": "Macro-enabled Excel workbook",
    ".html": "HTML attachment can host credential-harvesting forms",
    ".htm": "HTML attachment can host credential-harvesting forms",
}

MEDIUM_RISK_ATTACHMENT_EXTENSIONS = {
    ".zip": "Archive may hide malicious payloads",
    ".iso": "Disk image can bypass simple filtering",
    ".pdf": "PDF can contain links or embedded content",
}


def parse_email_bytes(content: bytes, filename: str = "uploaded.eml") -> ParsedEmail:
    message = BytesParser(policy=policy.default).parsebytes(content)
    subject = str(message.get("subject", "(no subject)"))
    sender = str(message.get("from", "unknown"))
    sender_addr = parseaddr(sender)[1].lower()
    sender_domain = sender_addr.split("@")[-1] if "@" in sender_addr else ""
    recipients = [addr.lower() for _, addr in getaddresses(message.get_all("to", []))]
    date = str(message.get("date", "unknown"))
    message_id = str(message.get("message-id", "")).strip("<>") or stable_message_id(content)

    body_parts: list[str] = []
    attachments: list[EmailArtifact] = []

    if message.is_multipart():
        for part in message.walk():
            disposition = part.get_content_disposition()
            content_type = part.get_content_type()
            filename_header = part.get_filename()

            if disposition == "attachment" or filename_header:
                payload = part.get_payload(decode=True) or b""
                filename = filename_header or "unnamed-attachment"
                extension = Path(filename).suffix.lower()
                risk_level, risk_reasons = classify_attachment(filename, content_type, len(payload))
                attachments.append(
                    EmailArtifact(
                        filename=filename,
                        sha256=hashlib.sha256(payload).hexdigest(),
                        content_type=content_type,
                        size_bytes=len(payload),
                        extension=extension or "none",
                        risk_level=risk_level,
                        risk_reasons=risk_reasons,
                    )
                )
                continue

            if content_type in {"text/plain", "text/html"}:
                body_parts.append(safe_get_content(part))
    else:
        body_parts.append(safe_get_content(message))

    body = "\n".join(part for part in body_parts if part).strip()
    urls = normalize_urls(URL_PATTERN.findall(body))
    emails = sorted(set(addr.lower() for addr in EMAIL_PATTERN.findall(body + "\n" + sender)))
    domains = sorted(extract_domains(urls, sender_domain, emails))
    suspicious_keywords = find_keywords(subject + "\n" + body)

    return ParsedEmail(
        message_id=message_id,
        subject=subject,
        sender=sender,
        sender_domain=sender_domain,
        recipients=recipients,
        date=date,
        body=body,
        urls=urls,
        domains=domains,
        emails=emails,
        attachments=attachments,
        suspicious_keywords=suspicious_keywords,
    )


def parse_email_file(path: Path) -> ParsedEmail:
    return parse_email_bytes(path.read_bytes(), path.name)


def safe_get_content(part) -> str:
    try:
        return str(part.get_content())
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def stable_message_id(content: bytes) -> str:
    return "msg-" + hashlib.sha256(content).hexdigest()[:16]


def normalize_urls(urls: list[str]) -> list[str]:
    cleaned = []
    for url in urls:
        stripped = url.rstrip(".,;:!?")
        if stripped not in cleaned:
            cleaned.append(stripped)
    return cleaned


def extract_domains(urls: list[str], sender_domain: str, emails: list[str]) -> set[str]:
    domains = set()
    if sender_domain:
        domains.add(sender_domain.lower())

    for url in urls:
        parsed = urlparse(url)
        host = parsed.netloc.lower().split("@")[-1].split(":")[0]
        if host:
            domains.add(host)

    for address in emails:
        if "@" in address:
            domains.add(address.split("@")[-1].lower())

    return {domain for domain in domains if domain}


def find_keywords(text: str) -> list[str]:
    lowered = text.lower()
    return sorted({keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered})


def classify_attachment(filename: str, content_type: str, size_bytes: int) -> tuple[str, list[str]]:
    extension = Path(filename).suffix.lower()
    reasons = []

    if extension in HIGH_RISK_ATTACHMENT_EXTENSIONS:
        reasons.append(HIGH_RISK_ATTACHMENT_EXTENSIONS[extension])
    elif extension in MEDIUM_RISK_ATTACHMENT_EXTENSIONS:
        reasons.append(MEDIUM_RISK_ATTACHMENT_EXTENSIONS[extension])

    if content_type in {"application/x-msdownload", "application/javascript", "text/javascript"}:
        reasons.append(f"Risky MIME type: {content_type}")

    if size_bytes == 0:
        reasons.append("Attachment is empty or could not be decoded")

    combined = " ".join(reasons)
    if extension in HIGH_RISK_ATTACHMENT_EXTENSIONS or "Risky MIME type" in combined:
        return "HIGH", reasons
    if reasons:
        return "MEDIUM", reasons
    return "LOW", ["No high-risk attachment traits detected"]
