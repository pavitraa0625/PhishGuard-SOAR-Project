# Submission Checklist

Use this checklist before uploading the project.

## Required Documentation

- [x] README: `README.md`
- [x] Setup Documentation: `SETUP.md`
- [x] Code Comments / Engineering Notes: `CODE_COMMENTS.md`
- [x] Threat Model Write-up: `THREAT_MODEL.md`
- [x] Demo Script: `DEMO_SCRIPT.md`

## Required Project Files

- [x] Python source code in `app/`
- [x] Sample `.eml` files in `samples/`
- [x] Mock threat intel in `data/mock_threat_intel.json`
- [x] Dependency list in `requirements.txt`
- [x] Environment template in `.env.example`
- [x] SQLite incident persistence implemented in `app/database.py`

## Demo Verification

- [ ] App starts with `uvicorn app.main:app --reload`
- [ ] Dashboard opens at `http://127.0.0.1:8000`
- [ ] `tricky_sharepoint_document.eml` returns HIGH
- [ ] `suspicious_payroll.eml` returns MEDIUM
- [ ] `benign_newsletter.eml` returns LOW
- [ ] Slack alert is received
- [ ] Jira ticket is created
- [ ] Markdown and JSON reports are generated in `reports/`
- [ ] Mock quarantine entry appears in `data/quarantined_messages.json`
- [ ] Mock proxy block entries appear in `data/blocked_iocs.json`

## Upload Format

Upload the project folder with this structure:

```text
SOAR_PROJECT/
  app/
  data/
  samples/
  README.md
  SETUP.md
  CODE_COMMENTS.md
  THREAT_MODEL.md
  DEMO_SCRIPT.md
  requirements.txt
  .env.example
```

Do not upload `.env` because it contains secrets.

Do not upload `.venv/`, `__pycache__/`, or generated logs/reports unless the organizers specifically ask for sample output.
