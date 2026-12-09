"""
PipelineGuard AI - Module 4: CI/CD Pipeline Security
Analyzes GitHub Actions workflows (.github/workflows/*.yml / *.yaml)
Detects excessive permissions, unpinned commit SHAs, pull_request_target injection,
expression injection, credential dumping, and remote execution.
"""

import re
from pathlib import Path
from typing import List, Dict, Any, Optional
import yaml

from .models import Finding


# ─── CI/CD Heuristic Rules ───────────────────────────────────────────────────

CICD_RULES = [
    {
        "id": "CICD-001",
        "severity": "CRITICAL",
        "category": "Exfiltration",
        "description": "Workflow exfiltrates credentials via curl/wget/http",
        "pattern": r"(?:curl|wget)\s+.*https?://(?!github\.com|raw\.githubusercontent\.com)[^\s]+.*(?:SECRET|TOKEN|KEY|AWS|PASSWORD|CREDENTIAL)",
        "remediation": "Do not transmit secret variables to external servers in workflow steps. Use sanctioned GitHub App integrations.",
        "confidence": "HIGH",
    },
    {
        "id": "CICD-002",
        "severity": "CRITICAL",
        "category": "Backdoor",
        "description": "Reverse shell or raw interactive socket in workflow step",
        "pattern": r"(?:nc|ncat|netcat|bash\s+-i|/dev/tcp/|mkfifo|python\s+-c.*socket|perl\s+-e.*socket)",
        "remediation": "Remove this command immediately. A reverse shell in a CI pipeline indicates attacker persistence.",
        "confidence": "CONFIRMED",
    },
    {
        "id": "CICD-003",
        "severity": "CRITICAL",
        "category": "Credential Exposure",
        "description": "Dumping environment variables or secrets to console or artifacts",
        "pattern": r"(?i)(?:printenv|env\s*>|set\s*>|echo\s+\$\{?(?:GITHUB_TOKEN|AWS_|SECRET|TOKEN|KEY|PASSWORD))",
        "remediation": "Never echo or print secrets to workflow step logs. GitHub Actions logs are often visible to collaborators.",
        "confidence": "HIGH",
    },
    {
        "id": "CICD-004",
        "severity": "HIGH",
        "category": "Expression Injection",
        "description": "Untrusted GitHub event context directly interpolated into run script",
        "pattern": r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|review|discussion)\.(?:title|body|name|message|head_ref)",
        "remediation": "Never interpolate `${{ github.event... }}` into a `run:` block. Assign it to an intermediate environment variable first: `env: TITLE: ${{ github.event.issue.title }}` and use `\"$TITLE\"`.",
        "confidence": "CONFIRMED",
    },
    {
        "id": "CICD-005",
        "severity": "HIGH",
        "category": "Insecure Trigger",
        "description": "Dangerous trigger `pull_request_target` executes in write-permission context",
        "pattern": r"\bpull_request_target\b",
        "remediation": "Avoid `pull_request_target` when checking out untrusted PR code from forks. Use `pull_request` instead or restrict permissions.",
        "confidence": "HIGH",
    },
    {
        "id": "CICD-006",
        "severity": "HIGH",
        "category": "Remote Execution",
        "description": "Piping remote script directly to shell execution (curl | bash)",
        "pattern": r"(?:curl|wget)\s+[^|]+\|\s*(?:bash|sh|zsh|python|perl)",
        "remediation": "Do not execute remote scripts without checksum verification. Download first, verify cryptographic hash, then execute.",
        "confidence": "HIGH",
    },
    {
        "id": "CICD-007",
        "severity": "HIGH",
        "category": "Excessive Permissions",
        "description": "Excessive `permissions: write-all` granted to workflow or job",
        "pattern": r"permissions:\s*(?:write-all|['\"]write-all['\"])",
        "remediation": "Follow the principle of least privilege. Grant only specific permissions needed (e.g. `contents: read`, `pull-requests: write`).",
        "confidence": "CONFIRMED",
    },
    {
        "id": "CICD-008",
        "severity": "MEDIUM",
        "category": "Unpinned Action",
        "description": "GitHub Action referenced by mutable branch/tag instead of immutable commit SHA",
        "pattern": r"uses:\s+([a-zA-Z0-9_\-\.]+/[a-zA-Z0-9_\-\.]+)@(main|master|latest|v[0-9]+(?:\.[0-9]+)?(?:\.[0-9]+)?)\b",
        "remediation": "Pin third-party actions to a full 40-character commit SHA (e.g., `uses: actions/checkout@b4ffde...`) to prevent tag hijacking.",
        "confidence": "HIGH",
    },
]


def scan_workflow_content(content: str, file_path: str) -> List[Finding]:
    """Scan GitHub Actions workflow YAML content line-by-line and structurally."""
    findings: List[Finding] = []
    lines = content.splitlines()

    # 1. Line-by-line pattern scanning
    for line_idx, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        for rule in CICD_RULES:
            try:
                match = re.search(rule["pattern"], line)
                if match:
                    findings.append(Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        category=rule["category"],
                        module="cicd",
                        file=file_path,
                        line=line_idx,
                        match=match.group(0)[:60],
                        description=rule["description"],
                        remediation=rule["remediation"],
                        confidence=rule["confidence"],
                        evidence=f"Line {line_idx}: {line[:90]}",
                        explanation=f"CI/CD workflow vulnerability detected. In GitHub Actions, misconfigurations allow attackers to compromise CI runners, forge release artifacts, or steal production secrets.",
                    ))
            except Exception:
                continue

    # 2. Structural YAML checks if valid YAML
    try:
        parsed = yaml.safe_load(content)
        if isinstance(parsed, dict):
            # Check top-level permissions
            perms = parsed.get("permissions")
            if perms == "write-all" or perms == {"all": "write"}:
                # Verify we didn't already catch this line
                if not any(f.rule_id == "CICD-007" for f in findings):
                    findings.append(Finding(
                        rule_id="CICD-007",
                        severity="HIGH",
                        category="Excessive Permissions",
                        module="cicd",
                        file=file_path,
                        line=1,
                        match="permissions: write-all",
                        description="Workflow grants unrestricted 'write-all' permissions.",
                        remediation="Explicitly specify only required scopes, e.g. `contents: read`.",
                        confidence="CONFIRMED",
                    ))
    except Exception:
        pass

    return findings


def scan_workflow_file(file_path: Path, repo_root: Optional[Path] = None) -> List[Finding]:
    """Scan a workflow YAML file."""
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)

    # Must be in .github/workflows/ or be a workflow yaml file (never .pipelineguard.yml)
    if file_path.suffix.lower() not in {".yml", ".yaml"} or "pipelineguard" in file_path.name.lower():
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return scan_workflow_content(content, rel_path)
    except Exception:
        return []
