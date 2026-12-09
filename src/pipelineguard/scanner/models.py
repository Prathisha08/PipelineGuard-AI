"""
PipelineGuard AI - Core Data Models
Provides structured representation for findings, scans, rules, and reports.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import hashlib
import json
import uuid
from datetime import datetime, timezone


SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 7.0,
    "MEDIUM": 4.0,
    "LOW": 1.0,
    "INFO": 0.2,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}


@dataclass
class Finding:
    rule_id: str
    severity: str                           # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str
    file: str
    line: int
    match: str                              # Sanitized / masked snippet
    description: str
    remediation: str
    module: str = "general"                 # secrets | malicious_code | dependencies | cicd | alerts | breaking_changes
    column: int = 0
    confidence: str = "CONFIRMED"           # CONFIRMED | HIGH | MEDIUM | LOW
    evidence: str = ""
    cve: Optional[str] = None
    fixed_version: Optional[str] = None
    package_name: Optional[str] = None
    current_version: Optional[str] = None
    fingerprint: str = ""
    suppressed: bool = False
    suppression_reason: Optional[str] = None
    explanation: Optional[str] = None
    name: str = ""                          # Vulnerability name / title
    code_snippet: Optional[str] = None      # Surrounding code excerpt
    remediation_status: str = "MANUAL_REQUIRED" # SAFE_AUTO_FIX | AI_ASSISTED | APPROVAL_REQUIRED | MANUAL_REQUIRED | NOT_REMEDIABLE
    remediation_level: int = 1              # 1 (Deterministic) | 2 (AST) | 3 (Context-aware) | 4 (AI)

    def __post_init__(self):
        if not self.name:
            self.name = self.description.split(".")[0].split(":")[0].strip()
        if not self.fingerprint:
            # Deterministic hash of rule + normalized file + line + category
            norm_file = self.file.replace("\\", "/").strip("./")
            raw = f"{self.rule_id}:{norm_file}:{self.line}:{self.category}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class ScanReport:
    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    repo_root: str = "."
    scan_type: str = "staged"               # staged | all | pr | url | file
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    risk_score: float = 0.0                 # 0 (Safe) to 100 (Extremely Risky)
    security_grade: str = "A+"              # A+, A, B, C, D, F
    blocked: bool = False
    blocking_reasons: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    dependencies_analyzed: int = 0
    workflows_analyzed: int = 0
    scan_duration_ms: int = 0
    summary: str = ""
    ai_summary: Optional[str] = None
    commit_author: Optional[str] = None
    branch: Optional[str] = None
    git_commit_hash: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() if hasattr(f, "to_dict") else f for f in self.findings]
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanReport":
        d = dict(data)
        raw_findings = d.pop("findings", [])
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        report = cls(**known)
        report.findings = [
            Finding.from_dict(f) if isinstance(f, dict) else f
            for f in raw_findings
        ]
        return report


def calculate_risk_score(findings: List[Finding]) -> tuple[float, str]:
    """
    Calculate repository risk score (0-100) and security grade (A+ through F).
    """
    if not findings:
        return 0.0, "A+"

    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 1.0) for f in findings if not f.suppressed)
    # Scale logarithmically/capped to 100
    # 1 Critical = 10 pts; 5 Criticals = 50 pts; max 100
    scaled = min(100.0, round(raw_score * 2.5, 1))

    if scaled == 0.0:
        grade = "A+"
    elif scaled < 15.0:
        grade = "A"
    elif scaled < 35.0:
        grade = "B"
    elif scaled < 60.0:
        grade = "C"
    elif scaled < 80.0:
        grade = "D"
    else:
        grade = "F"

    return scaled, grade
