from functools import lru_cache
import os
from pathlib import Path
from typing import Optional

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:
    load_dotenv = None


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
SAMPLES_DIR = BASE_DIR / "samples"
LOGS_DIR = BASE_DIR / "logs"
DB_PATH = DATA_DIR / "soar_incidents.db"

for directory in (DATA_DIR, REPORTS_DIR, SAMPLES_DIR, LOGS_DIR):
    directory.mkdir(parents=True, exist_ok=True)

if load_dotenv:
    load_dotenv(BASE_DIR / ".env")


class Settings:
    def __init__(self) -> None:
        self.app_name = os.getenv("APP_NAME", "PhishGuard SOAR")
        self.mock_mode = os.getenv("MOCK_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}
        self.virustotal_api_key: Optional[str] = os.getenv("VIRUSTOTAL_API_KEY") or None
        self.urlscan_api_key: Optional[str] = os.getenv("URLSCAN_API_KEY") or None
        self.slack_webhook_url: Optional[str] = os.getenv("SLACK_WEBHOOK_URL") or None
        self.jira_base_url: Optional[str] = clean_url(os.getenv("JIRA_BASE_URL"))
        self.jira_email: Optional[str] = os.getenv("JIRA_EMAIL") or None
        self.jira_api_token: Optional[str] = os.getenv("JIRA_API_TOKEN") or None
        self.jira_project_key: Optional[str] = os.getenv("JIRA_PROJECT_KEY") or None
        self.app_secret_key = os.getenv("APP_SECRET_KEY", "dev-only-change-me")
        self.analyst_username = os.getenv("ANALYST_USERNAME", "analyst")
        self.analyst_password = os.getenv("ANALYST_PASSWORD", "phishguard123")
        self.request_timeout_seconds = bounded_int(os.getenv("REQUEST_TIMEOUT_SECONDS"), 12, 3, 30)


@lru_cache
def get_settings() -> Settings:
    return Settings()


def bounded_int(value: str | None, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value) if value is not None else default
    except ValueError:
        parsed = default
    return max(minimum, min(maximum, parsed))


def clean_url(value: str | None) -> str | None:
    if not value:
        return None
    return value.rstrip("/")
