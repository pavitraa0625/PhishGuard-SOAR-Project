import json
from dataclasses import asdict
from datetime import datetime, timezone

from app.config import REPORTS_DIR
from app.models import EnrichmentResult, ParsedEmail, ResponseAction, RiskDecision


def create_incident_report(
    parsed_email: ParsedEmail,
    enrichments: list[EnrichmentResult],
    risk: RiskDecision,
    actions: list[ResponseAction],
    execution_seconds: float,
    incident_id: str | None = None,
) -> tuple[str, str, str]:
    incident_id = incident_id or build_incident_id()
    report = {
        "incident_id": incident_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "execution_seconds": round(execution_seconds, 2),
        "mitre_attack": [
            {"technique_id": "T1566", "name": "Phishing"},
            {"technique_id": "T1598", "name": "Phishing for Information"},
        ],
        "email": asdict(parsed_email),
        "enrichments": [asdict(item) for item in enrichments],
        "risk": asdict(risk),
        "actions": [asdict(action) for action in actions],
        "analyst_summary": analyst_summary(risk),
    }

    json_path = REPORTS_DIR / f"{incident_id}.json"
    markdown_path = REPORTS_DIR / f"{incident_id}.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    return incident_id, str(json_path), str(markdown_path)


def report_paths_for(incident_id: str) -> tuple[str, str]:
    json_path = REPORTS_DIR / f"{incident_id}.json"
    markdown_path = REPORTS_DIR / f"{incident_id}.md"
    return str(json_path), str(markdown_path)


def build_incident_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"INC-{stamp}"


def analyst_summary(risk: RiskDecision) -> str:
    if risk.severity == "HIGH":
        return "Likely phishing email. Immediate containment actions were executed in mock mode."
    if risk.severity == "MEDIUM":
        return "Suspicious email requiring analyst validation. Initial containment was performed."
    return "Low-confidence phishing report. No aggressive containment required."


def render_markdown(report: dict) -> str:
    email = report["email"]
    risk = report["risk"]
    lines = [
        f"# Incident Report: {report['incident_id']}",
        "",
        f"- Created: {report['created_at']}",
        f"- Execution Time: {report['execution_seconds']} seconds",
        f"- Severity: {risk['severity']}",
        f"- Risk Score: {risk['score']}/100",
        "",
        "## Email",
        "",
        f"- Subject: {email['subject']}",
        f"- Sender: {email['sender']}",
        f"- Sender Domain: {email['sender_domain']}",
        f"- Message ID: {email['message_id']}",
        "",
        "## Extracted IoCs",
        "",
        f"- URLs: {', '.join(email['urls']) or 'None'}",
        f"- Domains: {', '.join(email['domains']) or 'None'}",
        f"- Emails: {', '.join(email['emails']) or 'None'}",
        "",
        "## Attachment Analysis",
        "",
    ]

    if email["attachments"]:
        for attachment in email["attachments"]:
            lines.extend(
                [
                    f"- File: {attachment['filename']}",
                    f"  - SHA256: `{attachment['sha256']}`",
                    f"  - Extension: {attachment['extension']}",
                    f"  - Content Type: {attachment['content_type']}",
                    f"  - Size: {attachment['size_bytes']} bytes",
                    f"  - Risk: {attachment['risk_level']}",
                    f"  - Reasons: {', '.join(attachment['risk_reasons'])}",
                ]
            )
    else:
        lines.append("- None")

    lines.extend(
        [
            "",
        "## Threat Intelligence",
        "",
        ]
    )

    for enrichment in report["enrichments"]:
        lines.append(
            f"- {enrichment['ioc']} ({enrichment['source']}): "
            f"{enrichment['verdict']} / score {enrichment['score']}"
        )

    lines.extend(
        [
            "",
            "## Triage Reasons",
            "",
        ]
    )
    lines.extend(f"- {reason}" for reason in risk["reasons"])

    lines.extend(["", "## Response Actions", ""])
    lines.extend(
        f"- {action['action']} on {action['target']}: {action['status']} - {action['details']}"
        for action in report["actions"]
    )

    lines.extend(
        [
            "",
            "## MITRE ATT&CK",
            "",
            "- T1566 - Phishing",
            "- T1598 - Phishing for Information",
            "",
            "## Analyst Summary",
            "",
            report["analyst_summary"],
            "",
        ]
    )
    return "\n".join(lines)
