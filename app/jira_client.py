from app.config import get_settings
from app.models import ParsedEmail, RiskDecision


def jira_configured() -> bool:
    settings = get_settings()
    return all(
        [
            settings.jira_base_url,
            settings.jira_email,
            settings.jira_api_token,
            settings.jira_project_key,
        ]
    )


def create_jira_issue(parsed_email: ParsedEmail, risk: RiskDecision) -> dict:
    import requests

    settings = get_settings()
    if not jira_configured():
        raise ValueError("Jira settings are incomplete")

    payload = {
        "fields": {
            "project": {"key": settings.jira_project_key},
            "summary": f"[{risk.severity}] Phishing email detected - {parsed_email.subject[:90]}",
            "description": jira_description(parsed_email, risk),
            "issuetype": {"name": "Task"},
            "labels": ["soar", "phishing", "T1566", "T1598", risk.severity.lower()],
        }
    }
    response = requests.post(
        f"{settings.jira_base_url}/rest/api/3/issue",
        auth=(settings.jira_email, settings.jira_api_token),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        json=payload,
        timeout=settings.request_timeout_seconds,
    )
    response.raise_for_status()
    return response.json()


def jira_description(parsed_email: ParsedEmail, risk: RiskDecision) -> dict:
    return {
        "type": "doc",
        "version": 1,
        "content": [
            paragraph(f"Severity: {risk.severity}"),
            paragraph(f"Risk score: {risk.score}/100"),
            paragraph(f"Sender: {parsed_email.sender}"),
            paragraph(f"Subject: {parsed_email.subject}"),
            paragraph(f"Message ID: {parsed_email.message_id}"),
            heading("Extracted IoCs"),
            bullet_list(
                [
                    f"URLs: {', '.join(parsed_email.urls) or 'None'}",
                    f"Domains: {', '.join(parsed_email.domains) or 'None'}",
                    f"Emails: {', '.join(parsed_email.emails) or 'None'}",
                ]
            ),
            heading("Attachment Analysis"),
            bullet_list(attachment_lines(parsed_email)),
            heading("Triage Reasons"),
            bullet_list(risk.reasons),
            heading("MITRE ATT&CK"),
            bullet_list(["T1566 - Phishing", "T1598 - Phishing for Information"]),
            heading("Recommended Response"),
            paragraph(risk.recommendation),
        ],
    }


def paragraph(text: str) -> dict:
    return {
        "type": "paragraph",
        "content": [{"type": "text", "text": text}],
    }


def heading(text: str) -> dict:
    return {
        "type": "heading",
        "attrs": {"level": 3},
        "content": [{"type": "text", "text": text}],
    }


def bullet_list(items: list[str]) -> dict:
    return {
        "type": "bulletList",
        "content": [
            {
                "type": "listItem",
                "content": [paragraph(str(item))],
            }
            for item in items
        ],
    }


def attachment_lines(parsed_email: ParsedEmail) -> list[str]:
    if not parsed_email.attachments:
        return ["None"]
    return [
        (
            f"{item.filename} | risk={item.risk_level} | type={item.content_type} | "
            f"size={item.size_bytes} bytes | sha256={item.sha256} | "
            f"reasons={'; '.join(item.risk_reasons)}"
        )
        for item in parsed_email.attachments
    ]
