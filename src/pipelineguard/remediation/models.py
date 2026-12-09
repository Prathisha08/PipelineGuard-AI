"""
PipelineGuard AI - Remediation Engine Data Models
Defines patch proposals, remediation cycles, execution statuses, and report structures.
"""

from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional
import uuid
from datetime import datetime, timezone


@dataclass
class PatchProposal:
    patch_id: str
    rule_id: str
    category: str
    name: str
    file: str
    line: int
    end_line: int
    original_code: str
    replacement_code: str
    unified_diff: str
    description: str
    level: int = 1                          # 1: Deterministic | 2: AST | 3: Context-aware | 4: AI
    status: str = "SAFE_AUTO_FIX"           # SAFE_AUTO_FIX | AI_ASSISTED | APPROVAL_REQUIRED | MANUAL_REQUIRED | NOT_REMEDIABLE
    applied: bool = False
    verified: bool = False
    rolled_back: bool = False
    error: Optional[str] = None
    side_effects: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PatchProposal":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class RemediationCycle:
    cycle_number: int
    findings_before: int
    patches_attempted: int
    patches_applied: int
    patches_verified: int
    patches_rolled_back: int
    findings_after: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationReport:
    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    repo_root: str = "."
    total_cycles: int = 0
    original_risk_score: float = 0.0
    final_risk_score: float = 0.0
    original_grade: str = "F"
    final_grade: str = "A+"
    total_findings_initial: int = 0
    total_findings_final: int = 0
    patches_applied_count: int = 0
    patches_verified_count: int = 0
    patches_failed_count: int = 0
    cycles: List[RemediationCycle] = field(default_factory=list)
    applied_patches: List[PatchProposal] = field(default_factory=list)
    failed_patches: List[PatchProposal] = field(default_factory=list)
    remaining_findings: List[Dict[str, Any]] = field(default_factory=list)
    manual_actions: List[Dict[str, Any]] = field(default_factory=list)
    test_results: Dict[str, Any] = field(default_factory=dict)
    coverage_matrix: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["cycles"] = [c if isinstance(c, dict) else c.to_dict() for c in self.cycles]
        d["applied_patches"] = [p if isinstance(p, dict) else p.to_dict() for p in self.applied_patches]
        d["failed_patches"] = [p if isinstance(p, dict) else p.to_dict() for p in self.failed_patches]
        return d
