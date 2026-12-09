"""
PipelineGuard AI - Autonomous Remediation Engine Package
"""

from .models import PatchProposal, RemediationCycle, RemediationReport
from .registry import RemediationRegistry
from .patcher import AtomicPatcher
from .test_runner import ProjectTestRunner
from .loop import AutonomousRemediationOrchestrator, run_autonomous_fix_loop
from .reporting import RemediationReportGenerator, COVERAGE_MATRIX_METADATA
from .ai_provider import AIProvider, get_ai_provider

__all__ = [
    "PatchProposal",
    "RemediationCycle",
    "RemediationReport",
    "RemediationRegistry",
    "AtomicPatcher",
    "ProjectTestRunner",
    "AutonomousRemediationOrchestrator",
    "run_autonomous_fix_loop",
    "RemediationReportGenerator",
    "COVERAGE_MATRIX_METADATA",
    "AIProvider",
    "get_ai_provider",
]
