# Setup Documentation

This guide explains how to run PhishGuard SOAR for the hackathon demo.

## Requirements

- Python 3.10 or newer
- Internet connection for real VirusTotal, URLScan.io, Slack, and Jira integrations
- Optional API keys:
  - VirusTotal API key
  - URLScan.io API key
  - Slack incoming webhook URL
  - Jira Cloud API token

## Install

Open Command Prompt and run:

```bat
cd C:\Users\Meghana\Downloads\SOAR_PROJECT
py -m venv .venv
.\.venv\Scripts\activate.bat
pip install -r requirements.txt
copy .env.example .env
```

If `.env` already exists, do not overwrite it because it may contain API keys.

## Configure Mock Mode

For the safest live demo:

```env
MOCK_MODE=true
```

This uses mock threat intelligence, mock quarantine, mock proxy block, and local notification/ticket records.

## Configure Real Integration Mode

For real VirusTotal, URLScan.io, Slack, and Jira:

```env
MOCK_MODE=false
VIRUSTOTAL_API_KEY=your_virustotal_key
URLSCAN_API_KEY=your_urlscan_key
SLACK_WEBHOOK_URL=your_slack_webhook
JIRA_BASE_URL=https://your-site.atlassian.net
JIRA_EMAIL=your_jira_login_email
JIRA_API_TOKEN=your_jira_api_token
JIRA_PROJECT_KEY=SOAR
APP_NAME=PhishGuard SOAR
APP_SECRET_KEY=change-this-demo-secret
ANALYST_USERNAME=analyst
ANALYST_PASSWORD=phishguard123
```

Use only the Jira base URL, for example:

```text
https://meghanapandu1308.atlassian.net
```

Do not include `/jira/software/projects/...`.

## Run

```bat
cd C:\Users\Meghana\Downloads\SOAR_PROJECT
.\.venv\Scripts\activate.bat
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

For a custom demo login, set these in `.env`:

```env
APP_SECRET_KEY=use-a-random-secret
ANALYST_USERNAME=your_username
ANALYST_PASSWORD=your_password
```

## Test Samples

Recommended final demo:

```text
tricky_sharepoint_document.eml
```

Expected sample behavior:

```text
benign_newsletter.eml              -> LOW
suspicious_payroll.eml             -> MEDIUM
phishing_m365.eml                  -> HIGH
phishing_bank.eml                  -> HIGH
phishing_attachment_invoice.eml    -> HIGH
tricky_sharepoint_document.eml     -> HIGH
```

## Outputs

Generated reports:

```text
reports/
```

Mock quarantine:

```text
data/quarantined_messages.json
```

Mock proxy blocklist:

```text
data/blocked_iocs.json
```

Mock/local notifications:

```text
data/notifications.json
```

Action logs:

```text
logs/actions.log
```

SQLite incident database:

```text
data/soar_incidents.db
```

## Troubleshooting

If Jira tickets are not created, check:

- `MOCK_MODE=false`
- `JIRA_BASE_URL` is only `https://your-site.atlassian.net`
- `JIRA_EMAIL` is the Atlassian login email
- `JIRA_API_TOKEN` is an API token, not the account password
- `JIRA_PROJECT_KEY` matches the project key, for example `SOAR`

If Slack does not receive alerts, check:

- `SLACK_WEBHOOK_URL` is correct
- The webhook is connected to a channel
- The app was restarted after editing `.env`

If VirusTotal or URLScan return unknown, that is acceptable. The risk engine also uses local phishing heuristics.
