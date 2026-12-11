from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from app.config import BASE_DIR, REPORTS_DIR, SAMPLES_DIR, get_settings
from app.database import init_db, recent_incidents
from app.playbook import result_to_dict, run_playbook_from_bytes, run_playbook_from_file


settings = get_settings()
app = FastAPI(title=settings.app_name)
app.add_middleware(SessionMiddleware, secret_key=settings.app_secret_key, same_site="lax")
app.mount("/static", StaticFiles(directory=BASE_DIR / "app" / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "app" / "templates")
init_db()


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if is_authenticated(request):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "app_name": settings.app_name,
            "error": "",
        },
    )


@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if username == settings.analyst_username and password == settings.analyst_password:
        request.session["user"] = username
        return RedirectResponse("/", status_code=303)

    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "app_name": settings.app_name,
            "error": "Invalid analyst username or password",
        },
        status_code=401,
    )


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    if not is_authenticated(request):
        return RedirectResponse("/login", status_code=303)
    samples = sorted(path.name for path in SAMPLES_DIR.glob("*.eml"))
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "app_name": settings.app_name,
            "samples": samples,
            "mock_mode": settings.mock_mode,
            "integration_modes": integration_modes(),
        },
    )


@app.get("/api/samples")
def list_samples(request: Request):
    require_login(request)
    return {"samples": sorted(path.name for path in SAMPLES_DIR.glob("*.eml"))}


@app.get("/api/integrations")
def integrations(request: Request):
    require_login(request)
    return integration_modes()


@app.get("/api/incidents")
def incidents(request: Request, limit: int = 10):
    require_login(request)
    safe_limit = max(1, min(limit, 50))
    return {"incidents": recent_incidents(safe_limit)}


@app.post("/api/run")
async def run_playbook(
    request: Request,
    sample_name: str = Form(default=""),
    email_file: UploadFile | None = File(default=None),
):
    require_login(request)
    if email_file and email_file.filename:
        content = await email_file.read()
        if not content:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        result = run_playbook_from_bytes(content, email_file.filename)
        return JSONResponse(result_to_dict(result))

    if not sample_name:
        raise HTTPException(status_code=400, detail="Choose a sample or upload an email")

    sample_path = safe_sample_path(sample_name)
    result = run_playbook_from_file(sample_path)
    return JSONResponse(result_to_dict(result))


@app.get("/reports/{filename}")
def download_report(request: Request, filename: str):
    require_login(request)
    path = (REPORTS_DIR / filename).resolve()
    if REPORTS_DIR.resolve() not in path.parents:
        raise HTTPException(status_code=400, detail="Invalid report path")
    if not path.exists() or path.suffix not in {".json", ".md"}:
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(path)


@app.get("/report-view/{incident_id}", response_class=HTMLResponse)
def report_view(request: Request, incident_id: str):
    require_login(request)
    report_path = (REPORTS_DIR / f"{incident_id}.json").resolve()
    if REPORTS_DIR.resolve() not in report_path.parents or not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    import json

    report = json.loads(report_path.read_text(encoding="utf-8"))
    return templates.TemplateResponse(
        "print_report.html",
        {
            "request": request,
            "report": report,
        },
    )


def safe_sample_path(sample_name: str) -> Path:
    path = (SAMPLES_DIR / sample_name).resolve()
    if SAMPLES_DIR.resolve() not in path.parents:
        raise HTTPException(status_code=400, detail="Invalid sample path")
    if not path.exists() or path.suffix.lower() != ".eml":
        raise HTTPException(status_code=404, detail="Sample not found")
    return path


def integration_modes() -> dict:
    return {
        "threat_intel": "Mock data" if settings.mock_mode else "Real VirusTotal + URLScan.io",
        "slack": "Mock/local log" if settings.mock_mode or not settings.slack_webhook_url else "Real Slack webhook",
        "ticketing": (
            "Real Jira Cloud"
            if not settings.mock_mode
            and all(
                [
                    settings.jira_base_url,
                    settings.jira_email,
                    settings.jira_api_token,
                    settings.jira_project_key,
                ]
            )
            else "Local structured report"
        ),
        "quarantine": "Mock email quarantine",
        "proxy_block": "Mock proxy blocklist",
    }


def is_authenticated(request: Request) -> bool:
    return bool(request.session.get("user"))


def require_login(request: Request) -> None:
    if not is_authenticated(request):
        raise HTTPException(status_code=401, detail="Login required")
