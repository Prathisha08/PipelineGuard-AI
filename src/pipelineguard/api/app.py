"""
PipelineGuard AI - FastAPI Master Backend Server
Serves REST API, GitHub Webhooks, and web dashboard.
"""

import os
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from .database import engine, Base, SessionLocal
from .models import Organization, Repository, ScanRecord, FindingRecord
from .routes import auth, scans, repos, alerts, github, stats, terminal
from ..scanner.orchestrator import run_full_scan


# Initialize DB tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="PipelineGuard AI",
    description="Production-Ready, Real-Time GitHub Security and DevSecOps Platform",
    version="1.0.0",
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register route modules
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(repos.router)
app.include_router(alerts.router)
app.include_router(github.router)
app.include_router(stats.router)
app.include_router(terminal.router)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "PipelineGuard AI",
        "version": "1.0.0",
        "engines": ["secrets", "malicious_code", "dependencies", "cicd", "alerts", "breaking_changes"],
    }


# Static files mount for Web Dashboard
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
WEB_DIST = BASE_DIR / "web" / "dist"
DASHBOARD_DIR = BASE_DIR / "dashboard"

if WEB_DIST.exists():
    app.mount("/assets", StaticFiles(directory=str(WEB_DIST / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = WEB_DIST / full_path
        if file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(WEB_DIST / "index.html")
elif DASHBOARD_DIR.exists():
    @app.get("/dashboard")
    async def serve_legacy_dashboard():
        return FileResponse(DASHBOARD_DIR / "index.html")


def seed_demo_data_if_empty():
    """Seed initial demo repository and scan if DB is empty."""
    db = SessionLocal()
    try:
        if db.query(Organization).count() == 0:
            org = Organization(name="CyberDefense Corp", slug="cyberdefense-corp")
            db.add(org)
            db.flush()

            repo = Repository(
                org_id=org.id,
                name="payments-service",
                owner="cyberdefense",
                url="https://github.com/cyberdefense/payments-service",
                hook_active=True,
                last_risk_score=45.0,
                last_grade="C",
            )
            db.add(repo)
            db.commit()
    except Exception:
        pass
    finally:
        db.close()


seed_demo_data_if_empty()
