"""
PipelineGuard AI - FastAPI Backend Server
Serves scan results to the React/HTML dashboard over HTTP.
"""

from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pathlib import Path
import json
import sys
import os
import asyncio

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.orchestrator import run_full_scan, save_report_json, ScanReport
from dataclasses import asdict

app = FastAPI(title="PipelineGuard AI", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).parent.parent.parent
REPORT_PATH = BASE_DIR / "reports" / "latest.json"
HISTORY_PATH = BASE_DIR / "reports" / "history.json"

_current_scan: dict = {}
_scan_running: bool = False


def _load_report() -> dict:
    if REPORT_PATH.exists():
        return json.loads(REPORT_PATH.read_text())
    return {"total_findings": 0, "findings": [], "summary": "No scan yet"}


def _load_history() -> list:
    if HISTORY_PATH.exists():
        return json.loads(HISTORY_PATH.read_text())
    return []


def _append_history(report: dict):
    history = _load_history()
    history.append({
        "timestamp": report["timestamp"],
        "total": report["total_findings"],
        "critical": report["critical"],
        "high": report["high"],
        "medium": report["medium"],
        "low": report["low"],
        "blocked": report["blocked"],
    })
    history = history[-50:]  # Keep last 50
    HISTORY_PATH.write_text(json.dumps(history, indent=2))


@app.get("/api/report")
async def get_report():
    """Get the latest scan report."""
    return _load_report()


@app.get("/api/history")
async def get_history():
    """Get scan history (last 50 scans)."""
    return _load_history()


@app.get("/api/stats")
async def get_stats():
    """Get aggregate statistics."""
    report = _load_report()
    history = _load_history()
    return {
        "latest": {
            "timestamp": report.get("timestamp"),
            "total": report.get("total_findings", 0),
            "critical": report.get("critical", 0),
            "high": report.get("high", 0),
            "medium": report.get("medium", 0),
            "low": report.get("low", 0),
            "blocked": report.get("blocked", False),
        },
        "history_count": len(history),
        "total_scans": len(history),
        "scans_blocked": sum(1 for h in history if h.get("blocked")),
    }


@app.post("/api/scan")
async def trigger_scan(background_tasks: BackgroundTasks, repo_root: str = "."):
    """Trigger a new scan via API (used by dashboard)."""
    global _scan_running
    if _scan_running:
        raise HTTPException(status_code=409, detail="Scan already in progress")

    async def do_scan():
        global _scan_running
        _scan_running = True
        try:
            report = run_full_scan(repo_root=repo_root)
            REPORT_PATH.parent.mkdir(exist_ok=True)
            save_report_json(report, str(REPORT_PATH))
            _append_history(asdict(report))
        finally:
            _scan_running = False

    background_tasks.add_task(do_scan)
    return {"status": "scan_started"}


@app.get("/api/scan/status")
async def scan_status():
    return {"running": _scan_running}


@app.get("/health")
async def health():
    return {"status": "ok", "service": "PipelineGuard AI"}
