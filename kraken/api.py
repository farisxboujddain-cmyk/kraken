"""FastAPI server — REST API and web dashboard."""

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from kraken import __title__, __version__
from kraken.models import SourceType
from kraken.pipeline import KrakenPipeline

STATIC_DIR = Path(__file__).parent.parent / "static"

app = FastAPI(
    title=__title__,
    version=__version__,
    description="Kraken Cyber Defense Platform API",
)

pipeline = KrakenPipeline()


class ScanRequest(BaseModel):
    target: str
    source_type: str = "source_code"
    engines: list[str] = ["sast", "sca", "api", "ml"]


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    html_path = STATIC_DIR / "dashboard.html"
    if html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Kraken Cyber Defense Platform</h1><p>Dashboard not found.</p>")


@app.get("/api/health")
async def health():
    return {
        "status": "healthy",
        "platform": __title__,
        "version": __version__,
        "engines": ["sast", "sca", "api", "ml"],
        "languages": ["python", "javascript", "php", "java", "go", "cpp"],
    }


@app.get("/api/architecture")
async def architecture():
    return {
        "pipeline": [
            {"stage": "Data Ingestion", "components": ["Source Code", "Docker", "Binaries", "Network Traffic"]},
            {"stage": "Pre-processing", "components": ["Parsing", "Language Detection"]},
            {"stage": "Core Engine", "components": ["SAST/DAST", "SCA", "API Scanner", "ML Detector", "Knowledge Base"]},
            {"stage": "Risk Triage", "components": ["Severity Scoring", "Contextualization", "CVE Mapping"]},
            {"stage": "Remediation", "components": ["Recommendations", "Patch Management"]},
            {"stage": "Integration Hub", "components": ["CI/CD", "SIEM", "SOAR", "Cloud"]},
            {"stage": "Reporting", "components": ["Dashboard", "SARIF", "JSON Export"]},
        ]
    }


@app.post("/api/scan")
async def scan(request: ScanRequest):
    if not Path(request.target).exists():
        raise HTTPException(status_code=404, detail=f"Target not found: {request.target}")

    type_map = {
        "source_code": SourceType.SOURCE_CODE,
        "docker": SourceType.DOCKER,
        "binary": SourceType.BINARY,
    }
    source_type = type_map.get(request.source_type, SourceType.SOURCE_CODE)
    p = KrakenPipeline(engines=request.engines)
    report = p.scan(request.target, source_type)
    return report.to_dict()


def run_server(host: str = "127.0.0.1", port: int = 8080):
    import uvicorn
    print(f"\n🐙 Kraken Dashboard: http://{host}:{port}")
    print(f"📡 API Docs: http://{host}:{port}/docs\n")
    uvicorn.run(app, host=host, port=port)
