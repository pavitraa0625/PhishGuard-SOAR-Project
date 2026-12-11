# Threat Model

## Scope

PhishGuard SOAR handles reported phishing emails and automates the first response steps normally performed by SOC analysts.

## Protected Assets

- User mailboxes
- Credentials and session tokens
- Internal network users
- Proxy and web security controls
- SOC analyst time
- Incident response records

## Threats Addressed

| Threat | Description | MITRE ATT&CK |
|---|---|---|
| Credential phishing | Email links users to fake login pages | T1566, T1598 |
| Malicious attachments | Email includes suspicious HTML, Office, PDF, ZIP, or script files | T1566.001 |
| Sender spoofing | Sender domain imitates a trusted brand | T1566 |
| URL redirection | Link shorteners or redirect chains hide final phishing page | T1566 |
| Repeated campaigns | Similar IoCs appear across multiple reports | T1566 |

## Defensive Controls

- Automated IoC extraction
- Threat intelligence enrichment
- Risk-based triage
- Mock email quarantine
- Mock proxy URL/domain block
- Incident ticket and evidence report
- Optional SOC webhook notification

## Risk Scoring Logic

The playbook assigns a score from 0 to 100 using signals such as:

- Malicious threat intelligence verdicts
- Suspicious sender domains
- URL shorteners
- High-risk attachment types
- Credential-harvesting keywords
- Brand impersonation indicators

Severity levels:

- `LOW`: 0-29
- `MEDIUM`: 30-69
- `HIGH`: 70-100

## Limitations

- Mock quarantine and blocking represent real email/proxy APIs but do not modify production systems.
- VirusTotal and URLScan free tiers can be rate-limited.
- Password-protected attachments cannot be inspected deeply.
- Newly registered phishing domains may not have reputation yet.
- URL redirect chains may hide the final landing page.
- Attackers may use benign compromised domains.

## Future Improvements

- Microsoft Graph or Gmail API quarantine integration
- Zscaler, Squid, Palo Alto, or Cloudflare Gateway block integration
- MISP threat intelligence correlation as an optional future enterprise enhancement
- Sandbox detonation for attachments
- Case management integration with Jira, ServiceNow, or TheHive
- Analyst approval workflow for borderline cases
