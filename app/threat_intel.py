import json

from app.config import DATA_DIR, get_settings
from app.models import EnrichmentResult, ParsedEmail


MOCK_INTEL_PATH = DATA_DIR / "mock_threat_intel.json"


class ThreatIntelClient:
    def __init__(self) -> None:
        self.settings = get_settings()
        self.mock_intel = load_mock_intel()

    def enrich_email(self, parsed_email: ParsedEmail) -> list[EnrichmentResult]:
        results: list[EnrichmentResult] = []
        for url in parsed_email.urls:
            results.append(self.enrich_ioc(url, "url"))
        for domain in parsed_email.domains:
            results.append(self.enrich_ioc(domain, "domain"))
        for attachment in parsed_email.attachments:
            results.append(self.enrich_ioc(attachment.sha256, "file_hash"))
        return results

    def enrich_ioc(self, ioc: str, ioc_type: str) -> EnrichmentResult:
        if self.settings.mock_mode:
            return self.enrich_mock(ioc, ioc_type)

        vt_result = self.enrich_virustotal(ioc, ioc_type)
        if vt_result.verdict != "unknown":
            return vt_result

        if ioc_type == "url":
            return self.enrich_urlscan(ioc)

        return vt_result

    def enrich_mock(self, ioc: str, ioc_type: str) -> EnrichmentResult:
        exact = self.mock_intel.get(ioc.lower())
        contains = next(
            (
                value
                for key, value in self.mock_intel.items()
                if key.startswith("*") and key[1:].lower() in ioc.lower()
            ),
            None,
        )
        record = exact or contains

        if not record:
            return EnrichmentResult(
                ioc=ioc,
                ioc_type=ioc_type,
                source="MockIntel",
                verdict="unknown",
                score=10,
                details={"reason": "No matching threat intel record"},
            )

        return EnrichmentResult(
            ioc=ioc,
            ioc_type=ioc_type,
            source=record.get("source", "MockIntel"),
            verdict=record.get("verdict", "unknown"),
            score=int(record.get("score", 10)),
            details=record.get("details", {}),
        )

    def enrich_virustotal(self, ioc: str, ioc_type: str) -> EnrichmentResult:
        import requests

        api_key = self.settings.virustotal_api_key
        if not api_key:
            return unavailable(ioc, ioc_type, "VirusTotal", "Missing API key")

        endpoint = virustotal_endpoint(ioc, ioc_type)
        if not endpoint:
            return unavailable(ioc, ioc_type, "VirusTotal", "Unsupported IoC type")

        try:
            response = requests.get(
                endpoint,
                headers={"x-apikey": api_key},
                timeout=self.settings.request_timeout_seconds,
            )
            if response.status_code == 404:
                return unavailable(ioc, ioc_type, "VirusTotal", "Not found")
            response.raise_for_status()
            data = response.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            score = min(100, malicious * 25 + suspicious * 12)
            verdict = "malicious" if malicious else "suspicious" if suspicious else "clean"
            return EnrichmentResult(
                ioc=ioc,
                ioc_type=ioc_type,
                source="VirusTotal",
                verdict=verdict,
                score=score,
                details={"analysis_stats": stats},
            )
        except requests.RequestException as exc:
            return unavailable(ioc, ioc_type, "VirusTotal", str(exc))

    def enrich_urlscan(self, url: str) -> EnrichmentResult:
        import requests

        api_key = self.settings.urlscan_api_key
        if not api_key:
            return unavailable(url, "url", "URLScan.io", "Missing API key")

        try:
            response = requests.post(
                "https://urlscan.io/api/v1/scan/",
                headers={"API-Key": api_key, "Content-Type": "application/json"},
                json={"url": url, "visibility": "private"},
                timeout=self.settings.request_timeout_seconds,
            )
            if response.status_code in {400, 429}:
                return unavailable(url, "url", "URLScan.io", response.text[:160])
            response.raise_for_status()
            data = response.json()
            return EnrichmentResult(
                ioc=url,
                ioc_type="url",
                source="URLScan.io",
                verdict="submitted",
                score=35,
                details={
                    "uuid": data.get("uuid"),
                    "result": data.get("result"),
                    "message": data.get("message"),
                },
            )
        except requests.RequestException as exc:
            return unavailable(url, "url", "URLScan.io", str(exc))

def load_mock_intel() -> dict:
    if not MOCK_INTEL_PATH.exists():
        return {}
    return {key.lower(): value for key, value in json.loads(MOCK_INTEL_PATH.read_text()).items()}


def virustotal_endpoint(ioc: str, ioc_type: str) -> str | None:
    base = "https://www.virustotal.com/api/v3"
    if ioc_type == "domain":
        return f"{base}/domains/{ioc}"
    if ioc_type == "file_hash":
        return f"{base}/files/{ioc}"
    if ioc_type == "url":
        import base64

        encoded = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
        return f"{base}/urls/{encoded}"
    return None


def unavailable(ioc: str, ioc_type: str, source: str, reason: str) -> EnrichmentResult:
    return EnrichmentResult(
        ioc=ioc,
        ioc_type=ioc_type,
        source=source,
        verdict="unknown",
        score=10,
        details={"reason": reason},
    )
