"""
PipelineGuard AI - Autonomous Remediation Loop Orchestrator
Executes the autonomous loop:
SCAN -> ANALYZE -> GENERATE PATCH -> VALIDATE -> APPLY -> TEST -> RESCAN -> REPEAT
until zero safely fixable vulnerabilities remain or the iteration limit is reached.
"""

from pathlib import Path
from typing import Optional, List, Dict, Any, Callable, Tuple
from datetime import datetime, timezone
import subprocess

from ..scanner.orchestrator import run_full_scan
from ..scanner.models import ScanReport, Finding
from .models import RemediationReport, RemediationCycle, PatchProposal
from .registry import RemediationRegistry
from .patcher import AtomicPatcher
from .test_runner import ProjectTestRunner
from .reporting import RemediationReportGenerator


def _stage_git_file(repo_root: Path, file_rel_path: str) -> bool:
    """Safely stages verified modified source files into Git index without affecting other staged changes."""
    try:
        abs_file = (repo_root / file_rel_path).resolve()
        res = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            git_root = Path(res.stdout.strip())
            add_res = subprocess.run(
                ["git", "add", str(abs_file)],
                cwd=str(git_root),
                capture_output=True,
                text=True,
                timeout=5,
            )
            return add_res.returncode == 0
    except Exception:
        pass
    return False


class AutonomousRemediationOrchestrator:
    """Coordinates iterative autonomous security scanning and multi-pass remediation."""

    def __init__(
        self,
        repo_root: Path,
        max_iterations: int = 5,
        dry_run: bool = False,
        interactive: bool = False,
        run_tests: bool = True,
        config: Optional[Dict[str, Any]] = None,
        progress_callback: Optional[Callable[[str], None]] = None,
    ):
        self.repo_root = Path(repo_root).resolve()
        self.max_iterations = max_iterations
        self.dry_run = dry_run
        self.interactive = interactive
        self.run_tests_enabled = run_tests
        self.config = config or {}
        self.cb = progress_callback or (lambda msg: None)

        self.patcher = AtomicPatcher(self.repo_root)

    def run(self) -> Tuple[RemediationReport, ScanReport, ScanReport]:
        """
        Execute full autonomous remediation loop.
        Returns (RemediationReport, initial_scan_report, final_scan_report).
        """
        self.cb(f"🚀 Starting Autonomous Remediation Engine (Target: {self.repo_root})")

        # ── 1. Initial Baseline Scan ──
        self.cb("🔍 Pass 0: Executing comprehensive baseline security scan...")
        initial_scan = run_full_scan(repo_root=str(self.repo_root), scan_type="all")
        current_scan = initial_scan

        report = RemediationReport(
            repo_root=str(self.repo_root),
            original_risk_score=initial_scan.risk_score,
            original_grade=initial_scan.security_grade,
            total_findings_initial=initial_scan.total_findings,
        )

        if initial_scan.total_findings == 0:
            self.cb("✅ Repository is already clean! Zero security vulnerabilities detected.")
            report.final_risk_score = 0.0
            report.final_grade = "A+"
            report.total_findings_final = 0
            RemediationReportGenerator.save_reports(report, initial_scan, initial_scan, self.repo_root)
            return report, initial_scan, initial_scan

        self.cb(
            f"📊 Initial findings: {initial_scan.total_findings} "
            f"(Score: {initial_scan.risk_score}/100, Grade: {initial_scan.security_grade})"
        )

        all_applied_patches: List[PatchProposal] = []
        all_failed_patches: List[PatchProposal] = []
        attempted_patch_fingerprints = set()
        test_run_details = {}

        # ── 2. Iterative Autonomous Remediation Loop ──
        for iteration in range(1, self.max_iterations + 1):
            findings_before = current_scan.total_findings
            self.cb(f"\n⚡ Cycle {iteration}/{self.max_iterations}: Analyzing {findings_before} candidate findings...")

            # Generate candidate patches
            proposals: List[PatchProposal] = []
            for finding in current_scan.findings:
                if finding.suppressed:
                    continue
                # Skip already attempted ineffective patches to avoid infinite loops
                if finding.fingerprint in attempted_patch_fingerprints:
                    continue

                patch = RemediationRegistry.generate_patch(finding, self.repo_root)
                if patch:
                    proposals.append(patch)
                    attempted_patch_fingerprints.add(finding.fingerprint)

            if not proposals:
                self.cb(f"ℹ️  No further automatically fixable patches generated in Cycle {iteration}.")
                break

            self.cb(f"🛠️  Generated {len(proposals)} context-aware security patch(es):")
            cycle_applied = 0
            cycle_verified = 0
            cycle_rolled_back = 0

            for p in proposals:
                self.cb(f"   • [{p.rule_id}] {p.description} ({p.file}:{p.line})")

                if self.dry_run:
                    p.applied = False
                    p.description = f"[DRY RUN] {p.description}"
                    all_applied_patches.append(p)
                    cycle_applied += 1
                    continue

                # Interactive prompt if requested
                if self.interactive:
                    try:
                        ans = input(f"   Apply patch to {p.file}:{p.line}? [Y/n]: ").strip().lower()
                    except EOFError:
                        ans = "y"
                    if ans and ans not in {"y", "yes"}:
                        self.cb("   ⏭️  Skipped by user.")
                        continue

                # Apply atomically
                ok, err = self.patcher.apply_patch(p)
                if ok:
                    cycle_applied += 1
                    all_applied_patches.append(p)
                    self.cb(f"     ✅ Patched {p.file}:{p.line}")

                    # Run tests if enabled
                    if self.run_tests_enabled:
                        tests_ok, test_summary, test_details = ProjectTestRunner.run_tests(self.repo_root)
                        test_run_details = test_details
                        if not tests_ok:
                            self.cb(f"     ❌ Test regression detected: {test_summary}. Rolling back patch...")
                            self.patcher.rollback_patch(p)
                            p.rolled_back = True
                            p.error = f"Test failure: {test_summary}"
                            all_failed_patches.append(p)
                            cycle_rolled_back += 1
                            continue
                        else:
                            p.verified = True
                            cycle_verified += 1
                            if _stage_git_file(self.repo_root, p.file):
                                self.cb(f"     📦 Staged verified fix in Git: {p.file}")
                            for se in p.side_effects:
                                _stage_git_file(self.repo_root, se)
                    else:
                        p.verified = True
                        cycle_verified += 1
                        if _stage_git_file(self.repo_root, p.file):
                            self.cb(f"     📦 Staged verified fix in Git: {p.file}")
                        for se in p.side_effects:
                            _stage_git_file(self.repo_root, se)
                else:
                    self.cb(f"     ❌ Failed to patch {p.file}:{p.line}: {err}")
                    all_failed_patches.append(p)

            # If dry-run, stop after previewing
            if self.dry_run:
                self.cb("\n🔍 Dry-run complete. No files were written to disk.")
                break

            # Rescan to verify
            self.cb("🔄 Rescanning repository to verify vulnerability resolution...")
            current_scan = run_full_scan(repo_root=str(self.repo_root), scan_type="all")
            findings_after = current_scan.total_findings

            cycle = RemediationCycle(
                cycle_number=iteration,
                findings_before=findings_before,
                patches_attempted=len(proposals),
                patches_applied=cycle_applied,
                patches_verified=cycle_verified,
                patches_rolled_back=cycle_rolled_back,
                findings_after=findings_after,
            )
            report.cycles.append(cycle)

            self.cb(
                f"📈 Cycle {iteration} complete: Findings reduced from {findings_before} ➔ {findings_after} "
                f"(Risk Score: {current_scan.risk_score}/100, Grade: {current_scan.security_grade})"
            )

            # If 0 findings left, goal achieved!
            if findings_after == 0:
                self.cb("🎉 Zero remaining vulnerabilities! All security flaws successfully resolved.")
                break

            # If no progress made, stop to avoid looping
            if findings_after >= findings_before:
                self.cb("ℹ️  Remaining vulnerabilities require manual architectural action or credentials.")
                break

        # ── 3. Assemble Final Audit Report ──
        final_scan = current_scan
        report.total_cycles = len(report.cycles)
        report.final_risk_score = final_scan.risk_score
        report.final_grade = final_scan.security_grade
        report.total_findings_final = final_scan.total_findings
        report.patches_applied_count = len(all_applied_patches)
        report.patches_verified_count = len([p for p in all_applied_patches if p.verified])
        report.patches_failed_count = len(all_failed_patches)
        report.applied_patches = all_applied_patches
        report.failed_patches = all_failed_patches
        report.test_results = test_run_details

        # Document remaining findings & required manual actions
        for f in final_scan.findings:
            if not f.suppressed:
                report.remaining_findings.append(f.to_dict())
                report.manual_actions.append({
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    "action_required": f.remediation,
                    "description": f.description,
                })

        # Save scan_report.json, remediation_report.json, remediation_report.md
        saved_paths = RemediationReportGenerator.save_reports(
            report, initial_scan, final_scan, self.repo_root
        )

        self.cb("\n📄 Generated Audit Reports:")
        self.cb(f"   • {saved_paths['remediation_report_md'].name}")
        self.cb(f"   • {saved_paths['remediation_report_json'].name}")
        self.cb(f"   • {saved_paths['scan_report_json'].name}")

        return report, initial_scan, final_scan


def run_autonomous_fix_loop(
    repo_root: Path,
    max_iterations: int = 5,
    dry_run: bool = False,
    interactive: bool = False,
    run_tests: bool = True,
    config: Optional[Dict[str, Any]] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
) -> Tuple[RemediationReport, ScanReport, ScanReport]:
    """Helper entry point for CLI and API callers to run the autonomous fix loop."""
    orch = AutonomousRemediationOrchestrator(
        repo_root=repo_root,
        max_iterations=max_iterations,
        dry_run=dry_run,
        interactive=interactive,
        run_tests=run_tests,
        config=config,
        progress_callback=progress_callback,
    )
    return orch.run()
