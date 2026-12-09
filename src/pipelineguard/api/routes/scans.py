"""
PipelineGuard AI - Scan Management Endpoints
Handles remote GitHub URL scans, local scans, CLI sync, and scan report queries.
"""

import json
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from fastapi.responses import Response
from pydantic import BaseModel, HttpUrl
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ..database import get_db
from ..models import ScanRecord, FindingRecord, Repository, User
from ..auth import get_current_user_optional
from ...scanner.orchestrator import run_full_scan
from ...scanner.github_scanner import scan_github_repository, parse_and_validate_github_url
from ...scanner.models import ScanReport
from ...scanner.report_generator import (
    generate_html_report,
    generate_sarif_report,
    generate_csv_report,
    generate_json_report,
    generate_markdown_report,
)
from ...scanner.autopatch import generate_patches_for_report, apply_patch


router = APIRouter(prefix="/api/scans", tags=["scans"])


class ScanUrlRequest(BaseModel):
    url: str
    branch: Optional[str] = None
    token: Optional[str] = None


class ScanLocalRequest(BaseModel):
    repo_path: Optional[str] = "."
    scan_type: Optional[str] = "all"


class SyncScanRequest(BaseModel):
    scan_data: dict
    repo_name: Optional[str] = None


def persist_scan_report(report_dict: dict, db: Session, repo_id: Optional[str] = None) -> ScanRecord:
    """Persist ScanReport and its Findings into relational database."""
    record = ScanRecord(
        id=report_dict.get("scan_id"),
        repo_id=repo_id,
        scan_type=report_dict.get("scan_type", "staged"),
        branch=report_dict.get("branch"),
        commit_hash=report_dict.get("git_commit_hash"),
        total_findings=report_dict.get("total_findings", 0),
        critical=report_dict.get("critical", 0),
        high=report_dict.get("high", 0),
        medium=report_dict.get("medium", 0),
        low=report_dict.get("low", 0),
        info=report_dict.get("info", 0),
        risk_score=report_dict.get("risk_score", 0.0),
        security_grade=report_dict.get("security_grade", "A+"),
        blocked=report_dict.get("blocked", False),
        duration_ms=report_dict.get("scan_duration_ms", 0),
        files_scanned=report_dict.get("files_scanned", 0),
        summary=report_dict.get("summary", ""),
        raw_json=json.dumps(report_dict),
    )
    db.add(record)

    # Persist findings
    for f in report_dict.get("findings", []):
        finding = FindingRecord(
            scan_id=record.id,
            rule_id=f.get("rule_id", "GEN-001"),
            severity=f.get("severity", "LOW"),
            category=f.get("category", "General"),
            module=f.get("module", "general"),
            file=f.get("file", ""),
            line=f.get("line", 0),
            match=f.get("match", ""),
            description=f.get("description", ""),
            remediation=f.get("remediation", ""),
            cve=f.get("cve"),
            fixed_version=f.get("fixed_version"),
            confidence=f.get("confidence", "HIGH"),
            fingerprint=f.get("fingerprint", ""),
            suppressed=f.get("suppressed", False),
            suppression_reason=f.get("suppression_reason"),
        )
        db.add(finding)

    db.commit()
    db.refresh(record)
    return record


@router.post("/url")
def scan_github_url(
    req: ScanUrlRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    """
    Scan a GitHub repository URL directly.
    Applies strict SSRF checks, shallow clones to sandbox, runs all 6 engines.
    """
    valid, owner, repo_name, err = parse_and_validate_github_url(req.url)
    if not valid:
        raise HTTPException(status_code=400, detail=err)

    # Check or create repo record
    repo = None
    if user:
        repo = db.query(Repository).filter(
            Repository.org_id == user.org_id,
            Repository.owner == owner,
            Repository.name == repo_name,
        ).first()

        if not repo:
            repo = Repository(
                org_id=user.org_id,
                owner=owner,
                name=repo_name,
                url=req.url,
            )
            db.add(repo)
            db.commit()
            db.refresh(repo)

    # Execute real scan
    report = scan_github_repository(req.url, github_token=req.token, branch=req.branch)
    report_dict = report.to_dict()

    # Persist in DB
    record = persist_scan_report(report_dict, db, repo_id=repo.id if repo else None)

    if repo:
        repo.last_risk_score = report.risk_score
        repo.last_grade = report.security_grade
        db.commit()

    return report_dict


@router.post("/local")
def scan_local_repo(
    req: ScanLocalRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    """Trigger a local scan on the server/CLI target path."""
    report = run_full_scan(repo_root=req.repo_path, scan_type=req.scan_type or "all")
    report_dict = report.to_dict()
    persist_scan_report(report_dict, db)
    return report_dict


@router.post("/sync")
def sync_scan_from_cli(
    req: SyncScanRequest,
    db: Session = Depends(get_db),
):
    """Endpoint for CLI to push sanitized scan results to SaaS dashboard."""
    report_dict = req.scan_data
    record = persist_scan_report(report_dict, db)
    return {"status": "synced", "scan_id": record.id}


@router.get("")
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """List recent scans."""
    records = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).offset(offset).limit(limit).all()
    return [
        {
            "id": r.id,
            "repo_id": r.repo_id,
            "scan_type": r.scan_type,
            "branch": r.branch,
            "commit_hash": r.commit_hash,
            "total_findings": r.total_findings,
            "critical": r.critical,
            "high": r.high,
            "medium": r.medium,
            "low": r.low,
            "risk_score": r.risk_score,
            "security_grade": r.security_grade,
            "blocked": r.blocked,
            "duration_ms": r.duration_ms,
            "created_at": r.created_at,
            "summary": r.summary,
        }
        for r in records
    ]


@router.get("/latest")
def get_latest_scan(db: Session = Depends(get_db)):
    """Get the most recent scan."""
    record = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).first()
    if not record:
        return {"total_findings": 0, "findings": [], "summary": "No scans recorded yet."}
    if record.raw_json:
        return json.loads(record.raw_json)
    return {"id": record.id, "total_findings": record.total_findings, "blocked": record.blocked}


@router.get("/{scan_id}")
def get_scan_detail(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve full scan report with all findings."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    if record.raw_json:
        return json.loads(record.raw_json)

    findings = db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).all()
    return {
        "scan_id": record.id,
        "scan_type": record.scan_type,
        "created_at": record.created_at,
        "total_findings": record.total_findings,
        "critical": record.critical,
        "high": record.high,
        "medium": record.medium,
        "low": record.low,
        "risk_score": record.risk_score,
        "security_grade": record.security_grade,
        "blocked": record.blocked,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "category": f.category,
                "module": f.module,
                "file": f.file,
                "line": f.line,
                "match": f.match,
                "description": f.description,
                "remediation": f.remediation,
                "cve": f.cve,
                "fixed_version": f.fixed_version,
                "fingerprint": f.fingerprint,
                "suppressed": f.suppressed,
            }
            for f in findings
        ],
    }


def _export_scan_report(report_dict: dict, format_name: str) -> Response:
    """Helper to convert scan report dict to requested export format Response."""
    fmt = format_name.lower().strip()
    report = ScanReport.from_dict(report_dict)
    scan_id_short = report.scan_id[:8]

    if fmt == "html":
        content = generate_html_report(report)
        return Response(
            content=content,
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="pipelineguard_audit_{scan_id_short}.html"'},
        )
    elif fmt in {"sarif", "sarif-json"}:
        content = json.dumps(generate_sarif_report(report), indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="pipelineguard_{scan_id_short}.sarif"'},
        )
    elif fmt == "csv":
        content = generate_csv_report(report)
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="pipelineguard_audit_{scan_id_short}.csv"'},
        )
    elif fmt in {"md", "markdown"}:
        content = generate_markdown_report(report)
        return Response(
            content=content,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="pipelineguard_report_{scan_id_short}.md"'},
        )
    else:
        # Default JSON
        content = generate_json_report(report)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="pipelineguard_report_{scan_id_short}.json"'},
        )


@router.get("/latest/export")
def export_latest_scan(
    format: str = Query("html", description="Export format: html, sarif, csv, json, or markdown"),
    db: Session = Depends(get_db),
):
    """Export the most recent scan report in HTML, SARIF, CSV, JSON, or Markdown format."""
    record = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).first()
    if not record or not record.raw_json:
        raise HTTPException(status_code=404, detail="No scan report found to export.")
    report_dict = json.loads(record.raw_json)
    return _export_scan_report(report_dict, format)


@router.get("/{scan_id}/export")
def export_scan_by_id(
    scan_id: str,
    format: str = Query("html", description="Export format: html, sarif, csv, json, or markdown"),
    db: Session = Depends(get_db),
):
    """Export a specific scan report in HTML, SARIF, CSV, JSON, or Markdown format."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    if record.raw_json:
        report_dict = json.loads(record.raw_json)
    else:
        # Fallback reconstruct
        detail = get_scan_detail(scan_id, db)
        report_dict = detail
    return _export_scan_report(report_dict, format)


@router.get("/{scan_id}/patches")
def get_scan_patches(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve auto-patch proposals with unified diffs for a scan report."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record or not record.raw_json:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    report_dict = json.loads(record.raw_json)
    report = ScanReport.from_dict(report_dict)

    repo_root = report.repo_root
    proposals = generate_patches_for_report(report, repo_root if (repo_root and Path(repo_root).exists()) else ".")
    return {
        "scan_id": scan_id,
        "total_patches": len(proposals),
        "patches": [p.to_dict() for p in proposals],
    }


@router.post("/{scan_id}/patches/apply")
def apply_scan_patches(scan_id: str, db: Session = Depends(get_db)):
    """Apply auto-patches to the target repository files on disk."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record or not record.raw_json:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    report_dict = json.loads(record.raw_json)
    report = ScanReport.from_dict(report_dict)

    repo_root = report.repo_root
    if not repo_root or not Path(repo_root).exists():
        raise HTTPException(status_code=400, detail=f"Target repository path '{repo_root}' is not accessible on server filesystem.")

    proposals = generate_patches_for_report(report, repo_root)
    applied = 0
    errors = []
    for p in proposals:
        ok, err = apply_patch(p, repo_root)
        if ok:
            applied += 1
        else:
            errors.append({"file": p.file, "line": p.line, "error": err})

    return {
        "status": "completed",
        "total_proposed": len(proposals),
        "total_applied": applied,
        "errors": errors,
    }
