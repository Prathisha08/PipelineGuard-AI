"""
PipelineGuard AI - SQLAlchemy Database Models
Implements tenant-isolated schemas for organizations, users, repositories,
scans, findings, risk suppressions, and audit logs.
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, Text, DateTime, ForeignKey, Index
)
from sqlalchemy.orm import relationship

from .database import Base


def utcnow_str() -> str:
    return datetime.now(timezone.utc).isoformat()


class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(100), nullable=False)
    slug = Column(String(100), unique=True, nullable=False)
    api_key = Column(String(64), unique=True, nullable=False, default=lambda: f"pg_live_{uuid.uuid4().hex}")
    created_at = Column(String(40), default=utcnow_str)

    users = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    repositories = relationship("Repository", back_populates="organization", cascade="all, delete-orphan")
    suppressions = relationship("AlertSuppression", back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("organizations.id"), nullable=False)
    email = Column(String(150), unique=True, nullable=False, index=True)
    username = Column(String(50), nullable=False)
    hashed_password = Column(String(200), nullable=False)
    role = Column(String(20), default="developer")  # admin, security_engineer, developer
    created_at = Column(String(40), default=utcnow_str)

    organization = relationship("Organization", back_populates="users")


class Repository(Base):
    __tablename__ = "repositories"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("organizations.id"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    owner = Column(String(100), nullable=False)
    url = Column(String(255), nullable=False)
    is_private = Column(Boolean, default=False)
    default_branch = Column(String(50), default="main")
    hook_active = Column(Boolean, default=False)
    last_risk_score = Column(Float, default=0.0)
    last_grade = Column(String(5), default="A+")
    created_at = Column(String(40), default=utcnow_str)

    organization = relationship("Organization", back_populates="repositories")
    scans = relationship("ScanRecord", back_populates="repository", cascade="all, delete-orphan")


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    repo_id = Column(String(36), ForeignKey("repositories.id"), nullable=True, index=True)
    scan_type = Column(String(20), default="staged")  # staged, all, pr, url, file
    branch = Column(String(50), nullable=True)
    commit_hash = Column(String(40), nullable=True)
    commit_author = Column(String(100), nullable=True)
    total_findings = Column(Integer, default=0)
    critical = Column(Integer, default=0)
    high = Column(Integer, default=0)
    medium = Column(Integer, default=0)
    low = Column(Integer, default=0)
    info = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)
    security_grade = Column(String(5), default="A+")
    blocked = Column(Boolean, default=False)
    duration_ms = Column(Integer, default=0)
    files_scanned = Column(Integer, default=0)
    summary = Column(Text, nullable=True)
    raw_json = Column(Text, nullable=True)
    created_at = Column(String(40), default=utcnow_str, index=True)

    repository = relationship("Repository", back_populates="scans")
    findings = relationship("FindingRecord", back_populates="scan", cascade="all, delete-orphan")


class FindingRecord(Base):
    __tablename__ = "finding_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = Column(String(36), ForeignKey("scan_records.id"), nullable=False, index=True)
    rule_id = Column(String(20), nullable=False, index=True)
    severity = Column(String(10), nullable=False)
    category = Column(String(50), nullable=False)
    module = Column(String(30), nullable=False)
    file = Column(String(255), nullable=False)
    line = Column(Integer, default=0)
    match = Column(String(255), nullable=True)
    description = Column(Text, nullable=False)
    remediation = Column(Text, nullable=True)
    cve = Column(String(50), nullable=True)
    fixed_version = Column(String(50), nullable=True)
    confidence = Column(String(20), default="HIGH")
    fingerprint = Column(String(64), nullable=False, index=True)
    suppressed = Column(Boolean, default=False)
    suppression_reason = Column(Text, nullable=True)
    created_at = Column(String(40), default=utcnow_str)

    scan = relationship("ScanRecord", back_populates="findings")


class AlertSuppression(Base):
    __tablename__ = "alert_suppressions"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("organizations.id"), nullable=False, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)
    rule_id = Column(String(20), nullable=False)
    file = Column(String(255), nullable=False)
    justification = Column(Text, nullable=False)
    author = Column(String(100), nullable=False)
    created_at = Column(String(40), default=utcnow_str)
    expires_at = Column(String(40), nullable=True)

    organization = relationship("Organization", back_populates="suppressions")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), nullable=False, index=True)
    actor = Column(String(100), nullable=False)
    action = Column(String(50), nullable=False)  # e.g. "SCAN_TRIGGERED", "SUPPRESSION_CREATED", "COMMIT_BLOCKED"
    resource_type = Column(String(50), nullable=False)
    resource_id = Column(String(50), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(String(40), default=utcnow_str, index=True)
