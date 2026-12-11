# Code Comments and Engineering Notes

The project uses clear module names and focused functions so judges can navigate the code quickly. Inline comments are kept short and only used where the logic benefits from explanation.

## Important Modules

| File | Purpose |
|---|---|
| `app/main.py` | FastAPI routes, dashboard rendering, sample upload handling |
| `app/email_parser.py` | Email parsing, URL/domain/email extraction, attachment hashing and risk classification |
| `app/threat_intel.py` | VirusTotal, URLScan.io, and mock threat intelligence enrichment |
| `app/risk.py` | Risk scoring and triage decision logic |
| `app/response_actions.py` | Mock quarantine, mock proxy block, Slack notification, Jira/local ticket action flow |
| `app/jira_client.py` | Jira Cloud issue creation |
| `app/ticketing.py` | JSON and Markdown incident report generation |
| `app/database.py` | SQLite incident persistence and recent incident retrieval |
| `app/models.py` | Shared data models |

## Code Quality Choices

- The pipeline is modular so each team role maps to a clear file.
- External integrations fail gracefully and return degraded status instead of crashing the playbook.
- Secrets are read from `.env` and are not hardcoded.
- Generated artifacts are stored in `reports/`, `data/`, and `logs/`.
- Incident summaries are stored in SQLite for persistence beyond a single dashboard run.
- Mock quarantine and mock proxy blocking are used because the deliverable explicitly allows mock response actions.
- Attachment files are hashed and classified by metadata. They are not executed or opened.

## Key Comments In Code

Most functions are self-explanatory by name. The main security logic is concentrated in:

- `classify_attachment()` in `app/email_parser.py`
- `assess_risk()` in `app/risk.py`
- `execute_response()` in `app/response_actions.py`
- `create_incident_report()` in `app/ticketing.py`

These functions are suitable places to explain during Q&A.
