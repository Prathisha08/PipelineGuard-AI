"""
PipelineGuard AI - Connected Repositories Endpoints
"""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc

from ..database import get_db
from ..models import Repository, ScanRecord, User
from ..auth import get_current_user_optional


router = APIRouter(prefix="/api/repos", tags=["repos"])


class RegisterRepoRequest(BaseModel):
    name: str
    owner: str
    url: str
    default_branch: Optional[str] = "main"
    is_private: Optional[bool] = False


@router.get("")
def list_repositories(
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    query = db.query(Repository)
    if user:
        query = query.filter(Repository.org_id == user.org_id)
    repos = query.order_by(desc(Repository.created_at)).all()

    return [
        {
            "id": r.id,
            "name": r.name,
            "owner": r.owner,
            "url": r.url,
            "is_private": r.is_private,
            "default_branch": r.default_branch,
            "hook_active": r.hook_active,
            "last_risk_score": r.last_risk_score,
            "last_grade": r.last_grade,
            "created_at": r.created_at,
            "scan_count": len(r.scans),
        }
        for r in repos
    ]


@router.post("")
def register_repository(
    req: RegisterRepoRequest,
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional),
):
    org_id = user.org_id if user else "default-org"
    existing = db.query(Repository).filter(
        Repository.org_id == org_id,
        Repository.owner == req.owner,
        Repository.name == req.name,
    ).first()

    if existing:
        return {"id": existing.id, "message": "Repository already registered"}

    repo = Repository(
        org_id=org_id,
        name=req.name,
        owner=req.owner,
        url=req.url,
        default_branch=req.default_branch,
        is_private=req.is_private,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)

    return {
        "id": repo.id,
        "name": repo.name,
        "owner": repo.owner,
        "url": repo.url,
        "created_at": repo.created_at,
    }


@router.get("/{repo_id}")
def get_repository(repo_id: str, db: Session = Depends(get_db)):
    repo = db.query(Repository).filter(Repository.id == repo_id).first()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")

    recent_scans = db.query(ScanRecord).filter(ScanRecord.repo_id == repo_id).order_by(desc(ScanRecord.created_at)).limit(10).all()

    return {
        "id": repo.id,
        "name": repo.name,
        "owner": repo.owner,
        "url": repo.url,
        "is_private": repo.is_private,
        "default_branch": repo.default_branch,
        "hook_active": repo.hook_active,
        "last_risk_score": repo.last_risk_score,
        "last_grade": repo.last_grade,
        "scans": [
            {
                "id": s.id,
                "commit_hash": s.commit_hash,
                "branch": s.branch,
                "total_findings": s.total_findings,
                "blocked": s.blocked,
                "created_at": s.created_at,
            }
            for s in recent_scans
        ],
    }
