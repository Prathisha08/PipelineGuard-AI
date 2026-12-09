"""
PipelineGuard AI - Master Scanner Orchestrator
Runs all 6 problem scanners and produces a unified report.
"""

import json
import time
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Any
from pathlib import Path

from .secrets_scanner import Finding, scan_staged_files, scan_file
from .cicd_scanner import scan_staged_workflows, scan_cicd_file
from .code_scanner import scan_staged_code, scan_code_file
from .dependency_scanner import (
    scan_staged_dependencies,
    scan_requirements_txt,
    scan_package_json,
    scan_pyproject_toml,
)


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}


@dataclass
class ScanReport:
    timestamp: str
    repo_root: str
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    blocked: bool          # True if commit should be blocked
    findings: List[Dict[str, Any]]
    scan_duration_ms: int
    summary: str


def _count_severity(findings: List[Finding]) -> Dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def run_full_scan(repo_root: str = ".", files: List[str] = None) -> ScanReport:
    """
    Run all scanners against staged files (or a specific list of files).
    Returns a ScanReport with all findings.
    """
    start = time.monotonic()
    all_findings: List[Finding] = []

    if files:
        # Scan specific files (used from CLI with explicit paths)
        for f in files:
            path = Path(f)
            all_findings.extend(scan_file(f))          # secrets
            all_findings.extend(scan_code_file(f))     # malicious code
            if path.suffix.lower() in {".yml", ".yaml"}:
                all_findings.extend(scan_cicd_file(f)) # CI/CD attacks
            if path.name in {"requirements.txt", "requirements-dev.txt"}:
                all_findings.extend(scan_requirements_txt(f))
            if path.name == "package.json":
                all_findings.extend(scan_package_json(f))
            if path.name == "pyproject.toml":
                all_findings.extend(scan_pyproject_toml(f))
    else:
        # Scan git-staged files
        all_findings.extend(scan_staged_files(repo_root))
        all_findings.extend(scan_staged_workflows(repo_root))
        all_findings.extend(scan_staged_code(repo_root))
        all_findings.extend(scan_staged_dependencies(repo_root))

    # Deduplicate: same rule + file + line
    seen = set()
    unique: List[Finding] = []
    for f in all_findings:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    # Sort by severity
    unique.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    counts = _count_severity(unique)
    blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0
    duration = int((time.monotonic() - start) * 1000)

    if not unique:
        summary = "✅ All clear — no security issues found."
    else:
        parts = []
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if counts[sev]:
                parts.append(f"{SEVERITY_EMOJI[sev]} {counts[sev]} {sev}")
        summary = " | ".join(parts)
        if blocked:
            summary += " — ⛔ COMMIT BLOCKED"

    return ScanReport(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
        repo_root=str(Path(repo_root).resolve()),
        total_findings=len(unique),
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        blocked=blocked,
        findings=[asdict(f) for f in unique],
        scan_duration_ms=duration,
        summary=summary,
    )


def format_terminal_report(report: ScanReport) -> str:
    """Format report for terminal output with colors."""
    RESET = "\033[0m"
    BOLD  = "\033[1m"
    RED   = "\033[91m"
    ORANGE = "\033[33m"
    YELLOW = "\033[93m"
    BLUE  = "\033[94m"
    GREEN = "\033[92m"
    CYAN  = "\033[96m"
    DIM   = "\033[2m"

    SEV_COLOR = {
        "CRITICAL": RED + BOLD,
        "HIGH":     ORANGE + BOLD,
        "MEDIUM":   YELLOW,
        "LOW":      BLUE,
    }

    lines = [
        f"\n{BOLD}{CYAN}╔══════════════════════════════════════════════════════╗{RESET}",
        f"{BOLD}{CYAN}║          🛡️  PipelineGuard AI — Pre-Commit Scan       ║{RESET}",
        f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════╝{RESET}",
        f"{DIM}  Scanned: {report.timestamp}  |  {report.scan_duration_ms}ms{RESET}\n",
    ]

    if report.total_findings == 0:
        lines.append(f"  {GREEN}{BOLD}✅  All clear — no security issues detected!{RESET}\n")
    else:
        for finding in report.findings:
            sev = finding["severity"]
            color = SEV_COLOR.get(sev, "")
            lines.append(
                f"  {color}[{sev}]{RESET} {BOLD}{finding['rule_id']}{RESET} — {finding['description']}"
            )
            lines.append(f"         📄 {finding['file']}:{finding['line']}")
            lines.append(f"         🔍 {DIM}{finding['match']}{RESET}")
            lines.append(f"         💡 {finding['remediation']}\n")

        lines.append(f"\n  {BOLD}Summary:{RESET} {report.summary}")
        lines.append(
            f"  Findings: {RED}{report.critical} CRITICAL{RESET} | "
            f"{ORANGE}{report.high} HIGH{RESET} | "
            f"{YELLOW}{report.medium} MEDIUM{RESET} | "
            f"{BLUE}{report.low} LOW{RESET}"
        )

    if report.blocked:
        lines.append(f"\n  {RED}{BOLD}⛔  COMMIT BLOCKED — Fix CRITICAL/HIGH issues before committing.{RESET}")
        lines.append(f"  {DIM}Use `git restore --staged <file>` to unstage, fix, then re-stage.{RESET}")
    else:
        lines.append(f"\n  {GREEN}{BOLD}✅  Commit allowed. Review any MEDIUM/LOW findings.{RESET}")

    lines.append(f"\n{DIM}{'─' * 56}{RESET}\n")
    return "\n".join(lines)


def save_report_json(report: ScanReport, output_path: str) -> None:
    """Save report as JSON for dashboard consumption."""
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(asdict(report), f, indent=2)
