import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from app.database import save_incident
from app.email_parser import parse_email_bytes, parse_email_file
from app.models import PlaybookResult
from app.response_actions import execute_response
from app.risk import assess_risk
from app.threat_intel import ThreatIntelClient
from app.ticketing import build_incident_id, create_incident_report, report_paths_for


def run_playbook_from_file(path: Path) -> PlaybookResult:
    start = time.perf_counter()
    parsed_email = parse_email_file(path)
    return complete_playbook(parsed_email, start)


def run_playbook_from_bytes(content: bytes, filename: str) -> PlaybookResult:
    start = time.perf_counter()
    parsed_email = parse_email_bytes(content, filename)
    return complete_playbook(parsed_email, start)


def complete_playbook(parsed_email, start: float) -> PlaybookResult:
    intel_client = ThreatIntelClient()
    enrichments = intel_client.enrich_email(parsed_email)
    risk = assess_risk(parsed_email, enrichments)
    incident_id = build_incident_id()
    report_json, report_markdown = report_paths_for(incident_id)
    actions = execute_response(parsed_email, risk, incident_id, report_markdown)
    execution_seconds = time.perf_counter() - start
    incident_id, report_json, report_markdown = create_incident_report(
        parsed_email,
        enrichments,
        risk,
        actions,
        execution_seconds,
        incident_id=incident_id,
    )
    result = PlaybookResult(
        incident_id=incident_id,
        execution_seconds=round(execution_seconds, 2),
        parsed_email=parsed_email,
        enrichments=enrichments,
        risk=risk,
        actions=actions,
        report_json=report_json,
        report_markdown=report_markdown,
    )
    save_incident(result)
    return result


def result_to_dict(result: PlaybookResult) -> dict[str, Any]:
    return asdict(result)
