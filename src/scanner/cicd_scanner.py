"""
PipelineGuard AI - Problem 4: CI/CD Pipeline Attack Scanner
Detects malicious patterns in GitHub Actions workflows before commit.
"""

import re
import yaml
from pathlib import Path
from typing import List, Dict, Any
from .secrets_scanner import Finding


# ─── Suspicious CI/CD Patterns ───────────────────────────────────────────────

CICD_RULES = [
    {
        "id": "CICD-001",
        "severity": "CRITICAL",
        "description": "Credential exfiltration via curl/wget to external host",
        "pattern": r"(curl|wget)\s+.*(http[s]?://(?!github\.com|raw\.githubusercontent\.com)[^\s]+).*(secret|token|key|password|AWS|credential)",
        "remediation": "Never send secrets to external endpoints in workflows. Use GitHub Actions secrets and official actions.",
    },
    {
        "id": "CICD-002",
        "severity": "CRITICAL",
        "description": "Reverse shell or netcat backdoor detected",
        "pattern": r"(nc|ncat|netcat|bash\s+-i|/dev/tcp|mkfifo|python\s+-c.*socket|perl\s+-e.*socket)",
        "remediation": "Remove this command immediately. This pattern indicates a backdoor. Audit who pushed this change.",
    },
    {
        "id": "CICD-003",
        "severity": "CRITICAL",
        "description": "Environment secrets dumped to output or file",
        "pattern": r"(printenv|env\s*>|set\s*>|echo\s+\$\{?(GITHUB_TOKEN|AWS_|SECRET|TOKEN|KEY|PASSWORD))",
        "remediation": "Never print secrets to logs. Use `add-mask` in GitHub Actions to protect values.",
    },
    {
        "id": "CICD-004",
        "severity": "HIGH",
        "description": "Unverified/mutable action reference (no SHA pinning)",
        "pattern": r"uses:\s+[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+@(main|master|latest|HEAD|develop)",
        "remediation": "Pin actions to a full commit SHA (e.g., `uses: actions/checkout@a81bbbf8298c0fa03ea29cdc473d45769f953501`). Mutable tags can be hijacked.",
    },
    {
        "id": "CICD-005",
        "severity": "HIGH",
        "description": "Workflow triggered by pull_request from fork with write permissions",
        "pattern": r"pull_request_target",
        "remediation": "Avoid `pull_request_target` with checkout of untrusted code. Use `pull_request` or add explicit permission restrictions.",
    },
    {
        "id": "CICD-006",
        "severity": "HIGH",
        "description": "Dangerous use of ${{ github.event.* }} in run step (script injection)",
        "pattern": r'\$\{\{\s*github\.event\.(issue\.|pull_request\.|comment\.|head_commit\.)?(body|title|name|message)',
        "remediation": "Never use `github.event.*` values directly in `run:` steps. Assign to an env var first and sanitize.",
    },
    {
        "id": "CICD-007",
        "severity": "HIGH",
        "description": "Overly permissive workflow permissions (write-all)",
        "pattern": r"permissions:\s*(write-all|contents:\s*write.*actions:\s*write)",
        "remediation": "Use least-privilege permissions. Only grant the specific permissions your workflow needs.",
    },
    {
        "id": "CICD-008",
        "severity": "MEDIUM",
        "description": "Downloading and executing untrusted script from internet",
        "pattern": r"(curl|wget)\s+.*(http[s]?://[^\s|>]+)\s*\|\s*(bash|sh|python|ruby|node)",
        "remediation": "Never pipe remote scripts directly to a shell. Download, inspect, and verify checksums first.",
    },
    {
        "id": "CICD-009",
        "severity": "MEDIUM",
        "description": "Sudo or privilege escalation in CI",
        "pattern": r"\bsudo\s+(chmod\s+777|chown\s+root|install\b|apt|yum|apk)",
        "remediation": "Avoid broad privilege escalation. Use Docker with the minimum required user permissions.",
    },
    {
        "id": "CICD-010",
        "severity": "MEDIUM",
        "description": "Base64 encoded payload (potential obfuscation)",
        "pattern": r"base64\s+(-d|--decode|/d)\s*[|<]",
        "remediation": "Investigate base64-decoded payloads. Obfuscation is a common technique to hide malicious commands.",
    },
    {
        "id": "CICD-011",
        "severity": "LOW",
        "description": "Self-hosted runner used (increased attack surface)",
        "pattern": r"runs-on:\s*(self-hosted|\[.*self-hosted)",
        "remediation": "Self-hosted runners have persistent state. Ensure runners are ephemeral and isolated from production.",
    },
    {
        "id": "CICD-012",
        "severity": "HIGH",
        "description": "Workflow uses third-party action without organization verification",
        "pattern": r"uses:\s+(?!actions/|github/|docker/)([a-zA-Z0-9_-]+)/([a-zA-Z0-9_-]+)@",
        "remediation": "Audit third-party actions before use. Prefer GitHub-verified actions or pin to a specific SHA.",
    },
]

WORKFLOW_EXTENSIONS = {".yml", ".yaml"}
WORKFLOW_PATHS = {".github/workflows", ".github/workflow"}


def _is_workflow_file(path: Path) -> bool:
    """Check if file is a GitHub Actions workflow."""
    parts = path.parts
    for i, part in enumerate(parts):
        if part == ".github" and i + 1 < len(parts) and parts[i + 1] in ("workflows", "workflow"):
            return path.suffix.lower() in WORKFLOW_EXTENSIONS
    return False


def scan_cicd_file(file_path: str) -> List[Finding]:
    """Scan a single workflow/CI file for malicious patterns."""
    findings: List[Finding] = []
    path = Path(file_path)

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return findings

    lines = content.splitlines()

    for rule in CICD_RULES:
        compiled = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
        for line_no, line_text in enumerate(lines, start=1):
            if compiled.search(line_text):
                findings.append(Finding(
                    rule_id=rule["id"],
                    severity=rule["severity"],
                    category="CI/CD Attack",
                    file=file_path,
                    line=line_no,
                    match=line_text.strip()[:80],
                    description=rule["description"],
                    remediation=rule["remediation"],
                ))

    # YAML-level structural checks
    try:
        workflow = yaml.safe_load(content)
        findings.extend(_check_yaml_structure(workflow, file_path))
    except Exception:
        pass

    return findings


def _check_yaml_structure(workflow: Dict[str, Any], file_path: str) -> List[Finding]:
    """Deep YAML structural analysis of workflow."""
    findings: List[Finding] = []
    if not isinstance(workflow, dict):
        return findings

    # Check for missing top-level permissions (defaults to broad write)
    if "permissions" not in workflow:
        findings.append(Finding(
            rule_id="CICD-013",
            severity="LOW",
            category="CI/CD Misconfiguration",
            file=file_path,
            line=1,
            match="(no top-level permissions key)",
            description="Workflow has no explicit permissions block — defaults may be overly broad.",
            remediation="Add `permissions: read-all` at the top level and grant only required permissions per job.",
        ))

    return findings


def scan_staged_workflows(repo_root: str = ".") -> List[Finding]:
    """Scan all staged workflow files for CI/CD attacks."""
    import subprocess
    import os
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, cwd=repo_root,
    )
    staged = [f.strip() for f in result.stdout.splitlines() if f.strip()]
    all_findings: List[Finding] = []
    for rel_path in staged:
        full_path = os.path.join(repo_root, rel_path)
        path = Path(full_path)
        if path.suffix.lower() in WORKFLOW_EXTENSIONS:
            all_findings.extend(scan_cicd_file(full_path))
    return all_findings
