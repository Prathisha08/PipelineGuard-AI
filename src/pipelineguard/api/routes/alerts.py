"""
PipelineGuard AI - Alert Management & Audited Suppressions
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ..database import get_db
from ..models import AlertSuppression, AuditLog, User
from ..auth import get_current_user_optional


router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class CreateSuppressionRequest(BaseModel):
    fingerprint: str
    rule_id: str
    file: str
    justification: str
    author: Optional[str] = "Developer"
    expires_at: Optional[str] = None


@router.get("/suppressions")
def list_suppressions(
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    org_id = user.org_id if user else "default-org"
    supps = db.query(AlertSuppression).filter(AlertSuppression.org_id == org_id).order_by(desc(AlertSuppression.created_at)).all()
    return [
        {
            "id": s.id,
            "fingerprint": s.fingerprint,
            "rule_id": s.rule_id,
            "file": s.file,
            "justification": s.justification,
            "author": s.author,
            "created_at": s.created_at,
            "expires_at": s.expires_at,
        }
        for s in supps
    ]


@router.post("/suppressions")
def create_suppression(
    req: CreateSuppressionRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    org_id = user.org_id if user else "default-org"
    author = user.username if user else req.author

    supp = AlertSuppression(
        org_id=org_id,
        fingerprint=req.fingerprint,
        rule_id=req.rule_id,
        file=req.file,
        justification=req.justification,
        author=author,
        expires_at=req.expires_at,
    )
    db.add(supp)

    # Add audit log
    audit = AuditLog(
        org_id=org_id,
        actor=author,
        action="ALERT_SUPPRESSED",
        resource_type="finding",
        resource_id=req.fingerprint,
        details=f"Suppressed {req.rule_id} in {req.file}: {req.justification}",
    )
    db.add(audit)
    db.commit()
    db.refresh(supp)

    return {"status": "created", "suppression_id": supp.id}


@router.delete("/suppressions/{supp_id}")
def delete_suppression(
    supp_id: str,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    org_id = user.org_id if user else "default-org"
    supp = db.query(AlertSuppression).filter(
        AlertSuppression.id == supp_id,
        AlertSuppression.org_id == org_id,
    ).first()

    if not supp:
        raise HTTPException(status_code=404, detail="Suppression not found")

    db.delete(supp)
    db.commit()
    return {"status": "deleted"}
