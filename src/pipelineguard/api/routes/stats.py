"""
PipelineGuard AI - Dashboard Aggregate Metrics & Statistics
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from ..database import get_db
from ..models import ScanRecord, FindingRecord, Repository, AlertSuppression


router = APIRouter(prefix="/api/stats", tags=["stats"])


@router.get("")
def get_dashboard_stats(db: Session = Depends(get_db)):
    """Aggregate all DevSecOps metrics directly from recorded scan results."""
    total_scans = db.query(func.count(ScanRecord.id)).scalar() or 0
    blocked_scans = db.query(func.count(ScanRecord.id)).filter(ScanRecord.blocked == True).scalar() or 0
    allowed_scans = total_scans - blocked_scans

    total_repos = db.query(func.count(Repository.id)).scalar() or 0
    active_suppressions = db.query(func.count(AlertSuppression.id)).scalar() or 0

    # Severity distribution across all unsuppressed findings
    crit_count = db.query(func.count(FindingRecord.id)).filter(FindingRecord.severity == "CRITICAL", FindingRecord.suppressed == False).scalar() or 0
    high_count = db.query(func.count(FindingRecord.id)).filter(FindingRecord.severity == "HIGH", FindingRecord.suppressed == False).scalar() or 0
    med_count = db.query(func.count(FindingRecord.id)).filter(FindingRecord.severity == "MEDIUM", FindingRecord.suppressed == False).scalar() or 0
    low_count = db.query(func.count(FindingRecord.id)).filter(FindingRecord.severity == "LOW", FindingRecord.suppressed == False).scalar() or 0

    # Average risk score of last 10 scans
    recent_scans = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).limit(10).all()
    avg_risk = round(sum(s.risk_score for s in recent_scans) / len(recent_scans), 1) if recent_scans else 0.0

    # Latest scan details
    latest = recent_scans[0] if recent_scans else None

    return {
        "overview": {
            "total_scans": total_scans,
            "blocked_scans": blocked_scans,
            "allowed_scans": allowed_scans,
            "block_rate_percent": round((blocked_scans / total_scans * 100), 1) if total_scans > 0 else 0.0,
            "connected_repositories": total_repos,
            "active_suppressions": active_suppressions,
            "average_risk_score": avg_risk,
        },
        "findings_by_severity": {
            "CRITICAL": crit_count,
            "HIGH": high_count,
            "MEDIUM": med_count,
            "LOW": low_count,
            "TOTAL": crit_count + high_count + med_count + low_count,
        },
        "latest_scan": {
            "id": latest.id if latest else None,
            "timestamp": latest.created_at if latest else None,
            "risk_score": latest.risk_score if latest else 0.0,
            "security_grade": latest.security_grade if latest else "A+",
            "blocked": latest.blocked if latest else False,
            "total_findings": latest.total_findings if latest else 0,
        } if latest else None,
    }
