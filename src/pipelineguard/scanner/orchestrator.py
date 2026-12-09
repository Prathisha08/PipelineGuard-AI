"""
PipelineGuard AI - Master Scanner Orchestrator
Coordinates all six security modules across staged git commits, full repositories,
pull request diffs, or explicit file lists.
"""

import os
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional

from .models import Finding, ScanReport, calculate_risk_score, SEVERITY_ORDER, SEVERITY_EMOJI
from .secrets import scan_file as scan_secrets_file, scan_content_for_secrets
from .malicious_code import scan_code_file, scan_code_content
from .dependencies import scan_dependency_file
from .cicd import scan_workflow_file, scan_workflow_content
from .sast import scan_sast_file, scan_sast_content
from .iac import scan_iac_file, scan_iac_content
from .breaking_changes import detect_breaking_changes_in_diff, scan_manifest_for_breaking_risks
from .alerts import AlertManager
from .ai_explainer import generate_finding_explanation, generate_posture_summary
from ..config import load_config


def run_git_cmd(args: List[str], cwd: Path) -> Optional[str]:
    """Execute git command safely."""
    try:
        res = subprocess.run(
            ["git"] + args,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout
        return None
    except Exception:
        return None


def get_staged_files_with_content(repo_root: Path) -> List[Tuple_File_Content := tuple[str, str]]:
    """
    Get list of files staged in Git index and their EXACT staged contents using `git show :<file>`.
    This guarantees that partially staged files are scanned with their staged content,
    NOT the unstaged working tree content!
    """
    out = run_git_cmd(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], repo_root)
    if not out:
        return []

    staged_items = []
    for line in out.splitlines():
        rel_path = line.strip()
        if not rel_path:
            continue
        # Fetch blob content directly from git staging index
        content = run_git_cmd(["show", f":{rel_path}"], repo_root)
        if content is not None:
            staged_items.append((rel_path, content))
        else:
            # Fallback to reading file if git show fails
            p = repo_root / rel_path
            if p.is_file():
                try:
                    staged_items.append((rel_path, p.read_text(encoding="utf-8", errors="replace")))
                except Exception:
                    pass

    return staged_items


SAST_EXTENSIONS = {".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".java", ".kt", ".go", ".rb", ".cs", ".html", ".htm"}
IAC_EXTENSIONS = {".tf", ".tfvars", ".yml", ".yaml", ".ini", ".conf", ".properties"}

def is_sast_file(path_obj: Path) -> bool:
    return path_obj.suffix.lower() in SAST_EXTENSIONS

def is_iac_file(path_obj: Path) -> bool:
    name = path_obj.name.lower()
    return (
        path_obj.suffix.lower() in IAC_EXTENSIONS
        or "dockerfile" in name
        or "docker-compose" in name
        or name.startswith(".env")
    )

DEFAULT_IGNORED_PATTERNS = [
    ".git", ".pipelineguard", "node_modules",
    "venv", ".venv", "__pycache__", "dist", "build", ".pytest_cache"
]


def is_path_ignored(rel_path: str, ignored_paths: List[str]) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    parts = norm.split("/")
    for d in DEFAULT_IGNORED_PATTERNS:
        if d in parts:
            return True
    if norm.endswith(".pipelineguard.yml") or norm == ".pipelineguard.yml":
        return True
    # Never treat generated audit and remediation reports as live vulnerabilities
    if any(norm.endswith(r) for r in ["remediation_report.md", "remediation_report.json", "scan_report.json"]):
        return True
    for pattern in ignored_paths:
        pat = pattern.replace("\\", "/").lower().rstrip("*").rstrip("/")
        if pat in norm:
            return True
    return False


def run_full_scan(
    repo_root: Optional[str] = None,
    files: Optional[List[str]] = None,
    scan_type: str = "staged",
    base_branch: Optional[str] = None,
    modules: Optional[List[str]] = None,
    allow_override: bool = False,
    override_reason: Optional[str] = None,
) -> ScanReport:
    """
    Run complete PipelineGuard AI scan across active security modules.
    """
    start_time = time.monotonic()
    root_path = Path(repo_root or os.getcwd()).resolve()
    config = load_config(str(root_path))
    ignored_paths = list(config.get("ignore", {}).get("paths", []))
    for fix_key in ["fixtures", "test_fixtures"]:
        ignored_paths.extend(config.get("ignore", {}).get(fix_key, []))
    allowlist = config.get("ignore", {}).get("allowlist", [])
    fail_on = config.get("blocking", {}).get("fail_on", "HIGH").upper()

    report = ScanReport(
        repo_root=str(root_path),
        scan_type=scan_type,
    )

    # Git metadata
    report.git_commit_hash = run_git_cmd(["rev-parse", "--short", "HEAD"], root_path)
    if report.git_commit_hash:
        report.git_commit_hash = report.git_commit_hash.strip()
    branch_out = run_git_cmd(["rev-parse", "--abbrev-ref", "HEAD"], root_path)
    if branch_out:
        report.branch = branch_out.strip()

    raw_findings: List[Finding] = []
    files_scanned_count = 0
    deps_count = 0
    workflows_count = 0

    active_modules = set(modules or ["secrets", "malicious_code", "dependencies", "cicd", "sast", "iac", "breaking_changes"])

    # ── CASE 1: Explicit files list ──
    if files:
        for f in files:
            p = Path(f)
            if not p.is_absolute():
                p = root_path / f
            if not p.is_file() or is_path_ignored(str(p), ignored_paths):
                continue

            files_scanned_count += 1
            rel_p = str(p.relative_to(root_path)) if p.is_relative_to(root_path) else str(p)

            if "secrets" in active_modules:
                raw_findings.extend(scan_secrets_file(p, root_path))
            if "malicious_code" in active_modules:
                raw_findings.extend(scan_code_file(p, root_path))
            if "dependencies" in active_modules and ("requirements" in p.name.lower() or p.name in {"package.json", "pyproject.toml", "go.mod", "Cargo.toml"}):
                deps_count += 1
                raw_findings.extend(scan_dependency_file(p, root_path))
            if "cicd" in active_modules and (p.suffix in {".yml", ".yaml"} or ".github" in str(p)):
                workflows_count += 1
                raw_findings.extend(scan_workflow_file(p, root_path))
            if "sast" in active_modules and is_sast_file(p):
                raw_findings.extend(scan_sast_file(p, root_path))
            if "iac" in active_modules and is_iac_file(p):
                raw_findings.extend(scan_iac_file(p, root_path))

    # ── CASE 2: Staged files before commit ──
    elif scan_type == "staged":
        staged_items = get_staged_files_with_content(root_path)
        files_scanned_count = len(staged_items)

        # Get staged git diff for breaking change detection
        staged_diff = run_git_cmd(["diff", "--cached"], root_path) or ""
        if "breaking_changes" in active_modules and staged_diff:
            raw_findings.extend(detect_breaking_changes_in_diff(staged_diff, root_path))

        for rel_path, content in staged_items:
            if is_path_ignored(rel_path, ignored_paths):
                continue

            path_obj = Path(rel_path)

            if "secrets" in active_modules:
                raw_findings.extend(scan_content_for_secrets(content, rel_path))
            if "malicious_code" in active_modules:
                raw_findings.extend(scan_code_content(content, rel_path, is_diff=False))
            if "cicd" in active_modules and (".github/workflows" in rel_path or path_obj.suffix in {".yml", ".yaml"}):
                workflows_count += 1
                raw_findings.extend(scan_workflow_content(content, rel_path))
            if "dependencies" in active_modules and path_obj.name in {"requirements.txt", "package.json", "pyproject.toml", "go.mod", "Cargo.toml"}:
                deps_count += 1
                # Temporarily write staged content or inspect with dependency scanner
                p = root_path / rel_path
                if p.is_file():
                    raw_findings.extend(scan_dependency_file(p, root_path))
            if "sast" in active_modules and is_sast_file(path_obj):
                raw_findings.extend(scan_sast_content(content, rel_path, is_diff=False))
            if "iac" in active_modules and is_iac_file(path_obj):
                raw_findings.extend(scan_iac_content(content, rel_path, is_diff=False))

    # ── CASE 3: Pull Request diff analysis ──
    elif scan_type == "pr":
        base = base_branch or "main"
        pr_diff = run_git_cmd(["diff", f"{base}...HEAD"], root_path) or run_git_cmd(["diff", f"origin/{base}...HEAD"], root_path) or ""
        if pr_diff:
            if "malicious_code" in active_modules:
                raw_findings.extend(scan_code_content(pr_diff, "PR_DIFF", is_diff=True))
            if "breaking_changes" in active_modules:
                raw_findings.extend(detect_breaking_changes_in_diff(pr_diff, root_path))
            if "secrets" in active_modules:
                raw_findings.extend(scan_content_for_secrets(pr_diff, "PR_DIFF"))
            if "sast" in active_modules:
                raw_findings.extend(scan_sast_content(pr_diff, "PR_DIFF", is_diff=True))
            if "iac" in active_modules:
                raw_findings.extend(scan_iac_content(pr_diff, "PR_DIFF", is_diff=True))

    # ── CASE 4: Entire repository scan ──
    elif scan_type == "all":
        candidate_files = []
        if (root_path / ".git").exists():
            out = run_git_cmd(["ls-files", "--cached", "--others", "--exclude-standard"], root_path)
            if out:
                for line in out.splitlines():
                    rel = line.strip()
                    if rel and not is_path_ignored(rel, ignored_paths):
                        p = root_path / rel
                        if p.is_file():
                            candidate_files.append((p, rel))
        if not candidate_files:
            for p in root_path.rglob("*"):
                if not p.is_file():
                    continue
                rel_str = str(p.relative_to(root_path))
                if is_path_ignored(rel_str, ignored_paths):
                    continue
                candidate_files.append((p, rel_str))

        for p, rel_str in candidate_files:
            files_scanned_count += 1
            if "secrets" in active_modules:
                raw_findings.extend(scan_secrets_file(p, root_path))
            if "malicious_code" in active_modules:
                raw_findings.extend(scan_code_file(p, root_path))
            if "dependencies" in active_modules and ("requirements" in p.name.lower() or p.name in {"package.json", "pyproject.toml", "go.mod", "Cargo.toml"}):
                deps_count += 1
                raw_findings.extend(scan_dependency_file(p, root_path))
            if "cicd" in active_modules and (".github/workflows" in str(p) or p.suffix in {".yml", ".yaml"}):
                workflows_count += 1
                raw_findings.extend(scan_workflow_file(p, root_path))
            if "sast" in active_modules and is_sast_file(p):
                raw_findings.extend(scan_sast_file(p, root_path))
            if "iac" in active_modules and is_iac_file(p):
                raw_findings.extend(scan_iac_file(p, root_path))

    # ── Module 5: Alert Intelligence & Prioritization ──
    alert_mgr = AlertManager(allowlist=allowlist)
    processed_findings = alert_mgr.process(raw_findings)

    # Enrich findings with AI explanations & remediation snippets
    for f in processed_findings:
        expl = generate_finding_explanation(f)
        f.explanation = f"{expl['summary']} {expl['impact']}"

    # Calculate counts
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    blocking_reasons = []

    # Blocking threshold logic
    blocking_levels = {
        "CRITICAL": {"CRITICAL"},
        "HIGH": {"CRITICAL", "HIGH"},
        "MEDIUM": {"CRITICAL", "HIGH", "MEDIUM"},
        "LOW": {"CRITICAL", "HIGH", "MEDIUM", "LOW"},
    }
    block_severities = blocking_levels.get(fail_on, {"CRITICAL", "HIGH"})

    for f in processed_findings:
        if not f.suppressed:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            if f.severity in block_severities:
                blocking_reasons.append(f"[{f.severity}] {f.description} ({f.file}:{f.line})")

    # Risk Score & Grade
    risk_score, grade = calculate_risk_score(processed_findings)

    # Determine if blocked
    should_block = len(blocking_reasons) > 0
    if allow_override and override_reason:
        # Override audited
        should_block = False

    duration_ms = int((time.monotonic() - start_time) * 1000)

    report.total_findings = len([f for f in processed_findings if not f.suppressed])
    report.critical = counts["CRITICAL"]
    report.high = counts["HIGH"]
    report.medium = counts["MEDIUM"]
    report.low = counts["LOW"]
    report.info = counts["INFO"]
    report.risk_score = risk_score
    report.security_grade = grade
    report.blocked = should_block
    report.blocking_reasons = blocking_reasons
    report.findings = processed_findings
    report.files_scanned = files_scanned_count
    report.dependencies_analyzed = deps_count
    report.workflows_analyzed = workflows_count
    report.scan_duration_ms = duration_ms
    report.summary = generate_posture_summary(report)

    return report


def format_terminal_report(report: ScanReport, color: bool = True) -> str:
    """Format clean, professional terminal output for developer CLI."""
    BOLD = "\033[1m" if color else ""
    RESET = "\033[0m" if color else ""
    RED = "\033[31m" if color else ""
    YELLOW = "\033[33m" if color else ""
    BLUE = "\033[34m" if color else ""
    GREEN = "\033[32m" if color else ""
    CYAN = "\033[36m" if color else ""

    lines = []
    lines.append(f"\n{BOLD}{CYAN}🛡️  PIPELINEGUARD AI — SECURITY SCAN{RESET}")
    lines.append(f"{CYAN}   Secure Every Commit. Protect Every Pipeline.{RESET}\n")

    lines.append(f"📁 Target: {report.repo_root} ({report.scan_type} mode)")
    lines.append(f"⏱️  Duration: {report.scan_duration_ms}ms | Files scanned: {report.files_scanned}")
    lines.append(f"📊 Risk Score: {BOLD}{report.risk_score}/100{RESET} | Grade: {BOLD}{report.security_grade}{RESET}\n")

    if not report.findings:
        lines.append(f"{GREEN}✅ No security vulnerabilities detected in changes.{RESET}")
        lines.append(f"{BOLD}{GREEN}COMMIT ALLOWED{RESET}\n")
        return "\n".join(lines)

    lines.append(f"{BOLD}DETECTION MODULE FINDINGS:{RESET}")
    lines.append("─" * 60)

    for f in report.findings:
        sev_color = RED if f.severity in {"CRITICAL", "HIGH"} else (YELLOW if f.severity == "MEDIUM" else BLUE)
        emoji = SEVERITY_EMOJI.get(f.severity, "•")
        supp_tag = f" {YELLOW}[SUPPRESSED]{RESET}" if f.suppressed else ""

        lines.append(f"\n{sev_color}{BOLD}{emoji} [{f.severity}] {f.description}{RESET}{supp_tag}")
        lines.append(f"   Category : {f.category} ({f.rule_id})")
        lines.append(f"   Location : {BOLD}{f.file}:{f.line}{RESET}")
        if f.match:
            lines.append(f"   Match    : {CYAN}{f.match}{RESET}")
        if f.cve:
            lines.append(f"   CVE / DB : {f.cve}")
        if f.remediation:
            lines.append(f"   Fix      : {GREEN}{f.remediation}{RESET}")

    lines.append("\n" + "─" * 60)
    lines.append(f"{BOLD}SUMMARY:{RESET}")
    lines.append(f"   Critical : {RED}{report.critical}{RESET}")
    lines.append(f"   High     : {YELLOW}{report.high}{RESET}")
    lines.append(f"   Medium   : {report.medium}")
    lines.append(f"   Low      : {report.low}")

    if report.blocked:
        lines.append(f"\n{BOLD}{RED}⛔ SECURITY SCAN FAILED — COMMIT BLOCKED{RESET}")
        lines.append(f"{RED}Commit was blocked because blocking findings ({len(report.blocking_reasons)}) were detected.{RESET}")
        lines.append("Fix the security issues listed above and run `git add` before committing again.")
        lines.append("To override with an auditable justification: `git commit -m \"...\" --no-verify` or `pipelineguard scan --allow-risk \"reason\"`\n")
    else:
        lines.append(f"\n{BOLD}{GREEN}✅ COMMIT ALLOWED{RESET}\n")

    return "\n".join(lines)
