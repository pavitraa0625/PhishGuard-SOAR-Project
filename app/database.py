import json
import sqlite3
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from app.config import DB_PATH
from app.models import PlaybookResult


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                sender TEXT NOT NULL,
                subject TEXT NOT NULL,
                message_id TEXT NOT NULL,
                execution_seconds REAL NOT NULL,
                ioc_count INTEGER NOT NULL,
                action_count INTEGER NOT NULL,
                report_json TEXT NOT NULL,
                report_markdown TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )


def save_incident(result: PlaybookResult) -> None:
    init_db()
    parsed = result.parsed_email
    ioc_count = len(parsed.urls) + len(parsed.domains) + len(parsed.emails) + len(parsed.attachments)
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute(
            """
            INSERT OR REPLACE INTO incidents (
                incident_id,
                created_at,
                severity,
                risk_score,
                sender,
                subject,
                message_id,
                execution_seconds,
                ioc_count,
                action_count,
                report_json,
                report_markdown,
                details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.incident_id,
                datetime.now(timezone.utc).isoformat(),
                result.risk.severity,
                result.risk.score,
                parsed.sender,
                parsed.subject,
                parsed.message_id,
                result.execution_seconds,
                ioc_count,
                len(result.actions),
                result.report_json,
                result.report_markdown,
                json.dumps(asdict(result)),
            ),
        )


def recent_incidents(limit: int = 10) -> list[dict[str, Any]]:
    init_db()
    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            """
            SELECT
                incident_id,
                created_at,
                severity,
                risk_score,
                sender,
                subject,
                execution_seconds,
                ioc_count,
                action_count,
                report_json,
                report_markdown
            FROM incidents
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]
