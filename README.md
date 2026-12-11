# PhishGuard SOAR - Automated Phishing Response Playbook

PhishGuard SOAR is a hackathon-ready phishing response automation project. It ingests a suspicious email, extracts IoCs, enriches them with threat intelligence, calculates risk, performs mock response actions, and generates a structured incident report.

## Features

- Email ingestion from uploaded `.eml` files or bundled samples
- IoC extraction for URLs, domains, sender details, emails, attachments, and hashes
- Attachment analysis with SHA256 hashing, file extension risk classification, and VirusTotal hash lookup
- Threat intelligence enrichment using mock data by default
- Optional VirusTotal and URLScan.io API support
- Risk scoring and triage decision
- Mock quarantine, proxy block, and Slack notification actions
- Real Slack webhook notification support
- Structured Slack alert with incident ID, severity, score, IoCs, response actions, report path, and MITRE mapping
- Real Jira Cloud ticket creation support
- Incident ticket generation in JSON and Markdown
- SQLite incident persistence with recent incident history
- FastAPI dashboard for a clear live demo
- MITRE ATT&CK mapping: T1566 and T1598

## Setup

Detailed setup instructions are available in `SETUP.md`.

1. Install Python 3.10 or newer.
2. Open this folder in VS Code or PowerShell.
3. Create a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

4. Install dependencies:

```powershell
pip install -r requirements.txt
```

5. Copy `.env.example` to `.env`.

```powershell
Copy-Item .env.example .env
```

By default, the app runs in safe demo mode:

```text
MOCK_MODE=true
```

## Run

```powershell
uvicorn app.main:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

Default demo login:

```text
Username: analyst
Password: phishguard123
```

Change these in `.env` using `ANALYST_USERNAME` and `ANALYST_PASSWORD`.

## Demo Flow

1. Start the app.
2. Open the dashboard.
3. Select a bundled sample email or upload a `.eml` file.
4. Click **Run Playbook**.
5. Show extracted IoCs, enrichment, risk score, response actions, and generated report.

## Optional Real API Mode

Set these in `.env`:

```text
MOCK_MODE=false
VIRUSTOTAL_API_KEY=your_key
URLSCAN_API_KEY=your_key
SLACK_WEBHOOK_URL=your_slack_webhook
JIRA_BASE_URL=https://your-site.atlassian.net
JIRA_EMAIL=your_jira_login_email
JIRA_API_TOKEN=your_jira_api_token
JIRA_PROJECT_KEY=SOAR
```

The app still falls back gracefully if an API is unavailable or rate-limited.

## Jira Ticketing

When `MOCK_MODE=false` and Jira settings are present, MEDIUM and HIGH incidents create a real Jira issue.

Use only the Jira base URL:

```text
https://your-site.atlassian.net
```

Do not include `/jira/software/projects/...` in `JIRA_BASE_URL`.

The created Jira issue includes severity, score, sender, subject, extracted IoCs, triage reasons, MITRE mapping, and recommended response.

## Documentation

- `README.md` - project overview
- `SETUP.md` - installation, configuration, and troubleshooting
- `THREAT_MODEL.md` - threat model, ATT&CK mapping, limitations, and future work
- `CODE_COMMENTS.md` - module responsibilities and engineering notes
- `DEMO_SCRIPT.md` - presentation flow
- `SUBMISSION_CHECKLIST.md` - final verification checklist

## Project Structure

```text
app/
  main.py
  config.py
  playbook.py
  email_parser.py
  threat_intel.py
  risk.py
  response_actions.py
  ticketing.py
  models.py
  static/
  templates/
samples/
data/
reports/
logs/
```

## Incident Persistence

Each playbook run is stored in a local SQLite database:

```text
data/soar_incidents.db
```

The dashboard shows recent incidents from this database. The database is ignored by Git because it is generated runtime data.
