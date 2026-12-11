# 🛡️ PhishGuard SOAR
### Automated Phishing Detection & Incident Response Platform

**Detect. Analyze. Enrich. Respond.**

PhishGuard SOAR is a cybersecurity automation project designed to streamline phishing incident investigation and response. It processes suspicious emails, extracts Indicators of Compromise (IoCs), enriches threat intelligence, calculates risk scores, and executes automated incident response actions through a Security Orchestration, Automation, and Response (SOAR) workflow.

Built using Python and FastAPI, the platform provides an interactive dashboard for security analysts to investigate phishing incidents and review structured incident reports.

---

## 🚀 Key Features

- **Email Ingestion:** Upload `.eml` files or analyze bundled phishing email samples.
- **IoC Extraction:** Extract suspicious URLs, domains, sender information, email addresses, attachment details, and file hashes.
- **Attachment Analysis:** Calculate SHA-256 hashes, classify risky file extensions, and support VirusTotal hash lookups.
- **Threat Intelligence Enrichment:** Enrich extracted indicators using threat intelligence sources, with mock data available for demonstrations.
- **Risk Scoring:** Evaluate phishing incidents and generate risk-based triage decisions.
- **Automated Response:** Execute mock quarantine, proxy-blocking, and notification actions.
- **Slack Integration:** Send incident notifications through Slack webhooks.
- **Jira Integration:** Create Jira Cloud tickets for medium- and high-severity incidents.
- **Incident Reporting:** Generate structured incident reports in JSON and Markdown formats.
- **Incident History:** Maintain incident records using SQLite.
- **Interactive Dashboard:** Investigate incidents and monitor playbook execution through a FastAPI-powered interface.
- **MITRE ATT&CK Mapping:** Map relevant phishing techniques, including T1566 and T1598.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Suspicious Email / EML File] --> B[Email Ingestion]
    B --> C[Email Parsing]
    C --> D[IoC Extraction]
    D --> E[Attachment Analysis]
    E --> F[Threat Intelligence Enrichment]
    F --> G[Risk Scoring and Triage]
    G --> H[SOAR Response Playbook]
    H --> I[Quarantine / Proxy Block]
    H --> J[Slack Notifications]
    H --> K[Jira Ticket Creation]
    H --> L[Incident Report Generation]
    L --> M[SQLite Incident Database]
    M --> N[FastAPI Dashboard]
```

## 🔄 Incident Response Workflow

1. **Ingestion:** Receive a suspicious email through an uploaded EML file or sample.
2. **Analysis:** Parse email headers, sender information, body content, and attachments.
3. **Indicator Extraction:** Identify URLs, domains, email addresses, attachment hashes, and other relevant IoCs.
4. **Threat Intelligence:** Enrich extracted indicators using available threat intelligence integrations.
5. **Risk Assessment:** Calculate the incident risk score and determine the triage severity.
6. **Automated Response:** Execute the configured response playbook.
7. **Incident Management:** Generate reports and create tickets or notifications where configured.
8. **Monitoring:** Review incident details and history through the dashboard.

## 🧰 Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend Framework | FastAPI |
| ASGI Server | Uvicorn |
| Email Processing | EML parsing |
| Database | SQLite |
| Data Exchange | JSON |
| Threat Intelligence | VirusTotal, URLScan.io |
| Notifications | Slack Webhooks |
| Ticket Management | Jira Cloud |
| Security Framework | MITRE ATT&CK |
| Frontend | FastAPI Templates and Static Assets |

## 📂 Project Structure

```text
PhishGuard-SOAR-Project/
│
├── app/
│   ├── main.py
│   ├── config.py
│   ├── playbook.py
│   ├── email_parser.py
│   ├── threat_intel.py
│   ├── risk.py
│   ├── response_actions.py
│   ├── ticketing.py
│   ├── models.py
│   ├── static/
│   └── templates/
│
├── data/
├── logs/
├── samples/
│
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
├── SETUP.md
├── THREAT_MODEL.md
├── CODE_COMMENTS.md
├── DEMO_SCRIPT.md
└── SUBMISSION_CHECKLIST.md
```

Runtime-generated reports and database files may be created during execution.

## ⚙️ Installation & Setup

### Prerequisites

- Python 3.10 or newer
- Git
- pip

### 1. Clone the repository

```bash
git clone https://github.com/pavitraa0625/PhishGuard-SOAR-Project.git
cd PhishGuard-SOAR-Project
```

### 2. Create a virtual environment

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a local `.env` file from the example:

```powershell
Copy-Item .env.example .env
```

Configure the required credentials locally. Never commit your `.env` file or publish API keys, webhook URLs, or access tokens.

### 5. Start the application

```bash
uvicorn app.main:app --reload
```

### 6. Open the dashboard

```text
http://127.0.0.1:8000
```

Refer to [SETUP.md](SETUP.md) for detailed configuration and troubleshooting instructions.

## 🧪 Demo Workflow

1. Launch the FastAPI application.
2. Open the PhishGuard dashboard.
3. Select a bundled sample phishing email or upload an `.eml` file.
4. Run the response playbook.
5. Review extracted IoCs and threat intelligence results.
6. Inspect the risk score and triage decision.
7. Review the configured response actions.
8. Examine generated incident reports and incident history.

The project supports mock response mode for safe demonstrations without requiring live integrations.

## 🔐 Security Considerations

- Use mock mode for demonstrations and testing.
- Keep API keys and integration credentials in local environment variables.
- Never commit `.env` files or real credentials.
- Use authorized test emails and controlled environments.
- Validate response actions before enabling real integrations.
- Treat automated risk scores as investigation aids rather than definitive threat verdicts.

## 📚 Additional Documentation

| Document | Description |
|---|---|
| [SETUP.md](SETUP.md) | Installation and configuration |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threat model, ATT&CK mapping and limitations |
| [CODE_COMMENTS.md](CODE_COMMENTS.md) | Module responsibilities |
| [DEMO_SCRIPT.md](DEMO_SCRIPT.md) | Project demonstration guide |
| [SUBMISSION_CHECKLIST.md](SUBMISSION_CHECKLIST.md) | Project verification checklist |

## 🎯 Project Objective

The objective of PhishGuard SOAR is to demonstrate how security orchestration and automation can reduce manual effort in phishing incident investigation by combining email analysis, threat intelligence, risk-based triage, and structured incident response.

## 👩‍💻 Credits & Attribution

This repository contains an adapted copy of the original PhishGuard SOAR project.

Original source repository: [meghana13-beep/PhishGuard-SOAR-Automated-Phishing-Response-Playbook](https://github.com/meghana13-beep/-PhishGuard-SOAR-Automated-Phishing-Response-Playbook)

Original project author: Meghana13-beep.

This repository retains attribution to the original project. Please refer to the original repository and applicable license for usage and redistribution terms.

---

**PhishGuard SOAR — Automating Phishing Incident Response.**
