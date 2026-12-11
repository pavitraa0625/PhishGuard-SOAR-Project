# Demo Script

## 1. Opening

Our SOC receives many phishing reports daily. Manual investigation is repetitive and slow, so we built a SOAR playbook that automates the first response cycle.

## 2. Architecture

The phishing email enters the SOAR dashboard. The backend parses the message, extracts IoCs, enriches them using threat intelligence, scores the risk, performs mock response actions, and generates a structured ticket.

## 3. Live Demo

1. Open the dashboard.
2. Choose `phishing_m365.eml`.
3. Run the playbook.
4. Show:
   - Extracted URL and sender domain
   - Threat intel verdict
   - High risk score
   - Quarantine action
   - Proxy block action
   - Generated incident report

## 4. MITRE Alignment

- T1566: Phishing
- T1598: Phishing for Information

## 5. Real-World Fit

The demo uses mock response actions for safety, but the same architecture can connect to Microsoft Graph, Gmail, Zscaler, Cloudflare Gateway, Jira, ServiceNow, Slack, MISP, VirusTotal, and URLScan.io.

## 6. Closing

The playbook turns a manual phishing investigation into a repeatable automated workflow that completes within 60 seconds.
