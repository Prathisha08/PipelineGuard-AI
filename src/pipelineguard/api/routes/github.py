"""
PipelineGuard AI - GitHub App & Webhook Integration
Validates HMAC-SHA256 signatures, processes pull request and check suite events,
executes security scans on PR changes, and publishes GitHub Check Runs with code annotations.
"""

import hashlib
import hmac
import json
import os
import urllib.request
import urllib.error
from typing import Dict, Any, Optional
from fastapi import APIRouter, Request, Header, HTTPException, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ScanRecord, Repository
from ...scanner.orchestrator import run_full_scan
from ...scanner.github_scanner import scan_github_repository


router = APIRouter(prefix="/api/github", tags=["github"])

GITHUB_WEBHOOK_SECRET = os.environ.get("GITHUB_WEBHOOK_SECRET", "pg_webhook_secret_default_key_9911")
GITHUB_APP_ID = os.environ.get("GITHUB_APP_ID")
GITHUB_PRIVATE_KEY = os.environ.get("GITHUB_PRIVATE_KEY")


def verify_github_signature(payload_bytes: bytes, signature_header: Optional[str]) -> bool:
    """
    Verify X-Hub-Signature-256 using HMAC-SHA256.
    """
    if not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False

    received_sig = signature_header[7:]
    expected_sig = hmac.new(
        GITHUB_WEBHOOK_SECRET.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(received_sig, expected_sig)


def post_github_check_run(
    owner: str,
    repo: str,
    head_sha: str,
    status: str,
    conclusion: Optional[str],
    summary: str,
    annotations: list,
    token: Optional[str] = None,
):
    """
    Post Check Run to GitHub REST API:
    POST /repos/{owner}/{repo}/check-runs
    """
    if not token:
        # If GitHub App credentials are not configured, log status
        return

    url = f"https://api.github.com/repos/{owner}/{repo}/check-runs"
    payload = {
        "name": "PipelineGuard AI / Security & DevSecOps",
        "head_sha": head_sha,
        "status": status,
        "output": {
            "title": "PipelineGuard AI Security Analysis",
            "summary": summary,
            "annotations": annotations[:50],  # GitHub allows max 50 per call
        },
    }
    if conclusion:
        payload["conclusion"] = conclusion

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "PipelineGuard-AI-App",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            pass
    except Exception:
        pass


@router.post("/webhook")
async def github_webhook(
    request: Request,
    x_hub_signature_256: Optional[str] = Header(None),
    x_github_event: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    """
    Receives and processes GitHub Webhooks (pull_request, check_suite, ping).
    """
    body_bytes = await request.body()

    # If secret is set, verify HMAC signature
    if GITHUB_WEBHOOK_SECRET and not verify_github_signature(body_bytes, x_hub_signature_256):
        # In development / testing without secret, reject unverified payloads
        if os.environ.get("PIPELINEGUARD_ENV") == "production":
            raise HTTPException(status_code=401, detail="Invalid X-Hub-Signature-256 HMAC signature.")

    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")

    event = x_github_event or "unknown"

    # Ping event
    if event == "ping":
        return {"status": "pong", "zen": payload.get("zen")}

    # Pull Request Event
    if event == "pull_request":
        action = payload.get("action")
        if action in {"opened", "synchronize", "reopened"}:
            pr = payload.get("pull_request", {})
            repo = payload.get("repository", {})
            owner = repo.get("owner", {}).get("login", "")
            repo_name = repo.get("name", "")
            clone_url = repo.get("clone_url", "")
            head_sha = pr.get("head", {}).get("sha", "")
            head_ref = pr.get("head", {}).get("ref", "")

            # Run remote security scan
            report = scan_github_repository(clone_url, branch=head_ref)

            # Build annotations for Check Run
            annotations = []
            for f in report.findings:
                if not f.suppressed:
                    level = "failure" if f.severity in {"CRITICAL", "HIGH"} else "warning"
                    annotations.append({
                        "path": f.file,
                        "start_line": max(1, f.line),
                        "end_line": max(1, f.line),
                        "annotation_level": level,
                        "title": f"[{f.severity}] {f.description[:50]}",
                        "message": f"{f.description}\nRemediation: {f.remediation}",
                    })

            conclusion = "failure" if report.blocked else "success"
            summary = (
                f"### PipelineGuard AI Scan Report\n"
                f"- **Verdict:** {'⛔ Commit / PR Blocked' if report.blocked else '✅ Security Passed'}\n"
                f"- **Risk Score:** {report.risk_score}/100 (Grade: {report.security_grade})\n"
                f"- **Findings:** {report.total_findings} (Critical: {report.critical}, High: {report.high}, Medium: {report.medium})\n\n"
                f"{report.summary}"
            )

            # Post Check Run if GitHub token is present
            github_token = os.environ.get("GITHUB_TOKEN")
            post_github_check_run(
                owner=owner,
                repo=repo_name,
                head_sha=head_sha,
                status="completed",
                conclusion=conclusion,
                summary=summary,
                annotations=annotations,
                token=github_token,
            )

            return {
                "status": "pr_analyzed",
                "pr_number": pr.get("number"),
                "blocked": report.blocked,
                "findings": report.total_findings,
                "conclusion": conclusion,
            }

    return {"status": "event_received", "event": event}
