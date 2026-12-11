from dataclasses import dataclass, field
from typing import Any


@dataclass
class EmailArtifact:
    filename: str
    sha256: str
    content_type: str
    size_bytes: int
    extension: str
    risk_level: str
    risk_reasons: list[str] = field(default_factory=list)


@dataclass
class ParsedEmail:
    message_id: str
    subject: str
    sender: str
    sender_domain: str
    recipients: list[str]
    date: str
    body: str
    urls: list[str]
    domains: list[str]
    emails: list[str]
    attachments: list[EmailArtifact] = field(default_factory=list)
    suspicious_keywords: list[str] = field(default_factory=list)


@dataclass
class EnrichmentResult:
    ioc: str
    ioc_type: str
    source: str
    verdict: str
    score: int
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class RiskDecision:
    score: int
    severity: str
    recommendation: str
    reasons: list[str]


@dataclass
class ResponseAction:
    action: str
    status: str
    target: str
    details: str


@dataclass
class PlaybookResult:
    incident_id: str
    execution_seconds: float
    parsed_email: ParsedEmail
    enrichments: list[EnrichmentResult]
    risk: RiskDecision
    actions: list[ResponseAction]
    report_json: str
    report_markdown: str
