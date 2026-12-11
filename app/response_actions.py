import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from app.config import DATA_DIR, LOGS_DIR, get_settings
from app.jira_client import create_jira_issue, jira_configured
from app.models import ParsedEmail, ResponseAction, RiskDecision


QUARANTINE_PATH = DATA_DIR / "quarantined_messages.json"
BLOCKLIST_PATH = DATA_DIR / "blocked_iocs.json"
NOTIFICATIONS_PATH = DATA_DIR / "notifications.json"
ACTION_LOG_PATH = LOGS_DIR / "actions.log"


def execute_response(
    parsed_email: ParsedEmail,
    risk: RiskDecision,
    incident_id: str,
    report_markdown: str,
) -> list[ResponseAction]:
    actions: list[ResponseAction] = []

    if risk.severity in {"MEDIUM", "HIGH"}:
        actions.append(quarantine_message(parsed_email, risk))

    if risk.severity == "HIGH":
        targets = sorted(set(parsed_email.urls + parsed_email.domains))
        for target in targets:
            actions.append(block_ioc(target, risk))

    if risk.severity in {"MEDIUM", "HIGH"}:
        actions.append(create_ticket(parsed_email, risk))

    actions.append(create_notification(parsed_email, risk, incident_id, report_markdown, actions))
    return actions


def quarantine_message(parsed_email: ParsedEmail, risk: RiskDecision) -> ResponseAction:
    record = {
        "timestamp": utc_now(),
        "message_id": parsed_email.message_id,
        "sender": parsed_email.sender,
        "subject": parsed_email.subject,
        "severity": risk.severity,
        "risk_score": risk.score,
    }
    append_json_record(QUARANTINE_PATH, record)
    action = ResponseAction(
        action="quarantine_email",
        status="success",
        target=parsed_email.message_id,
        details="Message quarantined in mock email security gateway",
    )
    log_action(action)
    return action


def block_ioc(target: str, risk: RiskDecision) -> ResponseAction:
    record = {
        "timestamp": utc_now(),
        "ioc": target,
        "severity": risk.severity,
        "risk_score": risk.score,
        "control": "mock_proxy_blocklist",
    }
    append_unique_ioc(BLOCKLIST_PATH, record)
    action = ResponseAction(
        action="block_ioc",
        status="success",
        target=target,
        details="IoC added to mock proxy blocklist",
    )
    log_action(action)
    return action


def create_notification(
    parsed_email: ParsedEmail,
    risk: RiskDecision,
    incident_id: str,
    report_markdown: str,
    prior_actions: list[ResponseAction],
) -> ResponseAction:
    settings = get_settings()
    message = {
        "timestamp": utc_now(),
        "title": f"{severity_label(risk.severity)} Phishing Detected",
        "incident_id": incident_id,
        "message_id": parsed_email.message_id,
        "subject": parsed_email.subject,
        "sender": parsed_email.sender,
        "risk_score": risk.score,
        "severity": risk.severity,
        "top_iocs": top_iocs(parsed_email),
        "actions": summarize_actions(prior_actions),
        "report_path": report_markdown,
        "mitre": "T1566 - Phishing, T1598 - Phishing for Information",
    }

    if settings.slack_webhook_url and not settings.mock_mode:
        import requests

        try:
            response = requests.post(
                settings.slack_webhook_url,
                json=format_slack_payload(message),
                timeout=settings.request_timeout_seconds,
            )
            response.raise_for_status()
            status = "success"
            details = "Notification sent to Slack webhook"
        except requests.RequestException as exc:
            status = "degraded"
            details = f"Slack webhook failed; notification recorded locally: {exc}"
            append_json_record(NOTIFICATIONS_PATH, message)
    else:
        status = "success"
        details = "SOC notification recorded locally in mock mode"
        append_json_record(NOTIFICATIONS_PATH, message)

    action = ResponseAction(
        action="notify_soc",
        status=status,
        target="SOC",
        details=details,
    )
    log_action(action)
    return action


def create_ticket(parsed_email: ParsedEmail, risk: RiskDecision) -> ResponseAction:
    settings = get_settings()
    if jira_configured() and not settings.mock_mode:
        try:
            issue = create_jira_issue(parsed_email, risk)
            issue_key = issue.get("key", "unknown")
            issue_url = f"{settings.jira_base_url}/browse/{issue_key}"
            action = ResponseAction(
                action="create_jira_ticket",
                status="success",
                target=issue_key,
                details=f"Jira ticket created: {issue_url}",
            )
        except Exception as exc:
            action = ResponseAction(
                action="create_jira_ticket",
                status="degraded",
                target=settings.jira_project_key or "Jira",
                details=f"Jira ticket creation failed: {exc}",
            )
    else:
        action = ResponseAction(
            action="create_ticket",
            status="success",
            target=parsed_email.message_id,
            details="Structured local incident report will be generated",
        )

    log_action(action)
    return action


def append_json_record(path: Path, record: dict) -> None:
    existing = json.loads(path.read_text()) if path.exists() else []
    existing.append(record)
    path.write_text(json.dumps(existing, indent=2))


def append_unique_ioc(path: Path, record: dict) -> None:
    existing = json.loads(path.read_text()) if path.exists() else []
    if not any(item.get("ioc") == record["ioc"] for item in existing):
        existing.append(record)
    path.write_text(json.dumps(existing, indent=2))


def log_action(action: ResponseAction) -> None:
    ACTION_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with ACTION_LOG_PATH.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"timestamp": utc_now(), **asdict(action)}) + "\n")


def format_slack_message(message: dict) -> str:
    return (
        f"{message['title']} | Incident: {message['incident_id']} | "
        f"Score: {message['risk_score']}/100 | Sender: {message['sender']}"
    )


def format_slack_payload(message: dict) -> dict:
    top_iocs = "\n".join(f"- {ioc}" for ioc in message["top_iocs"]) or "- None"
    actions = "\n".join(f"- {action}" for action in message["actions"]) or "- None"
    text = format_slack_message(message)
    return {
        "text": text,
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": message["title"], "emoji": True},
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Incident:*\n{message['incident_id']}"},
                    {"type": "mrkdwn", "text": f"*Risk Score:*\n{message['risk_score']}/100"},
                    {"type": "mrkdwn", "text": f"*Severity:*\n{message['severity']}"},
                    {"type": "mrkdwn", "text": f"*MITRE:*\n{message['mitre']}"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Sender:* {message['sender']}\n"
                        f"*Subject:* {message['subject']}"
                    ),
                },
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Top IoCs:*\n{top_iocs}"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*Actions Taken:*\n{actions}"}},
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"*Report:* `{message['report_path']}`"},
                ],
            },
        ],
    }


def severity_label(severity: str) -> str:
    labels = {
        "HIGH": ":rotating_light: [HIGH]",
        "MEDIUM": ":warning: [MEDIUM]",
        "LOW": ":white_check_mark: [LOW]",
    }
    return labels.get(severity, f"[{severity}]")


def top_iocs(parsed_email: ParsedEmail) -> list[str]:
    iocs = []
    iocs.extend(parsed_email.urls[:2])
    iocs.extend(domain for domain in parsed_email.domains if domain not in iocs)
    iocs.extend(
        f"{attachment.filename} sha256={attachment.sha256[:24]}... risk={attachment.risk_level}"
        for attachment in parsed_email.attachments[:2]
    )
    return iocs[:6]


def summarize_actions(actions: list[ResponseAction]) -> list[str]:
    labels = {
        "quarantine_email": "Email quarantined",
        "block_ioc": "IoC added to proxy blocklist",
        "create_jira_ticket": "Jira ticket created",
        "create_ticket": "Local incident ticket generated",
    }
    summaries = []
    for action in actions:
        label = labels.get(action.action, action.action)
        summaries.append(f"{label} ({action.status})")
    return summaries


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
