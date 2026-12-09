"""
PipelineGuard AI - Problem 1: Secret Leakage Scanner
Detects API keys, tokens, passwords, .env files before they are committed.
"""

import re
import os
from dataclasses import dataclass, field
from typing import List, Tuple
from pathlib import Path


@dataclass
class Finding:
    rule_id: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    category: str
    file: str
    line: int
    match: str
    description: str
    remediation: str


# ─── Secret Pattern Rules ────────────────────────────────────────────────────

SECRET_PATTERNS: List[Tuple[str, str, str, str, str]] = [
    # (rule_id, severity, description, regex, remediation)
    (
        "SEC-001", "CRITICAL",
        "AWS Access Key ID",
        r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
        "Rotate the AWS key immediately at https://console.aws.amazon.com/iam and use environment variables or AWS Secrets Manager.",
    ),
    (
        "SEC-002", "CRITICAL",
        "AWS Secret Access Key",
        r"(?i)aws[_\-\s]*secret[_\-\s]*access[_\-\s]*key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?",
        "Rotate the key and store it in AWS Secrets Manager or environment variables.",
    ),
    (
        "SEC-003", "CRITICAL",
        "GitHub Personal Access Token",
        r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}",
        "Revoke the token at https://github.com/settings/tokens and use GitHub Actions secrets.",
    ),
    (
        "SEC-004", "CRITICAL",
        "Generic Private Key Block",
        r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "Never commit private keys. Use a secrets vault (HashiCorp Vault, AWS Secrets Manager).",
    ),
    (
        "SEC-005", "HIGH",
        "Google API Key",
        r"AIza[0-9A-Za-z\-_]{35}",
        "Restrict key usage in Google Cloud Console and move to environment variables.",
    ),
    (
        "SEC-006", "HIGH",
        "Slack Bot / Webhook Token",
        r"xox[baprs]-([0-9a-zA-Z]{10,48})",
        "Rotate the Slack token and store it in a secrets manager.",
    ),
    (
        "SEC-007", "HIGH",
        "Generic Password in Code",
        r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"](?!placeholder|changeme|example|xxxx|<)[^'\"]{6,}['\"]",
        "Use environment variables or a secrets manager. Never hard-code passwords.",
    ),
    (
        "SEC-008", "HIGH",
        "JWT / Bearer Token",
        r"(?i)(authorization|bearer)\s*[=:]\s*['\"]?ey[A-Za-z0-9_-]{20,}",
        "Remove JWT from code; pass via environment variables or HTTP headers at runtime.",
    ),
    (
        "SEC-009", "MEDIUM",
        "Database Connection String with Credentials",
        r"(?i)(postgresql|mysql|mongodb|redis|mssql):\/\/[^:]+:[^@]+@",
        "Move the connection string to an environment variable; use .env.example without secrets.",
    ),
    (
        "SEC-010", "MEDIUM",
        "Stripe Secret Key",
        r"sk_live_[0-9a-zA-Z]{24,}",
        "Rotate the Stripe key and store it in environment variables.",
    ),
    (
        "SEC-011", "MEDIUM",
        ".env file committed",
        r"^\.env$",
        "Add .env to .gitignore. Provide a .env.example with placeholder values.",
        # NOTE: this is matched against file name, handled separately
    ),
    (
        "SEC-012", "HIGH",
        "OpenAI API Key",
        r"sk-[A-Za-z0-9]{20,}",
        "Rotate the key at https://platform.openai.com/api-keys and use environment variables.",
    ),
]

# Files that should never be committed
BLOCKED_FILENAMES = {
    ".env", ".env.local", ".env.production", ".env.development",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".pem", ".p12", ".pfx",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".pdf",
    ".zip", ".tar", ".gz", ".exe", ".dll", ".so", ".dylib",
}


def _is_binary(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(8192)
        return b"\x00" in chunk
    except Exception:
        return True


def scan_file(file_path: str) -> List[Finding]:
    """Scan a single file for secrets and sensitive data."""
    findings: List[Finding] = []
    path = Path(file_path)

    # Check blocked file names
    if path.name in BLOCKED_FILENAMES or path.suffix in {".pem", ".p12", ".pfx"}:
        findings.append(Finding(
            rule_id="SEC-011",
            severity="CRITICAL",
            category="Sensitive File",
            file=file_path,
            line=0,
            match=path.name,
            description=f"Sensitive file '{path.name}' should never be committed.",
            remediation="Add this file to .gitignore and remove it from staging with `git rm --cached <file>`.",
        ))
        return findings

    if _is_binary(path):
        return findings

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return findings

    lines = content.splitlines()

    for rule_id, severity, description, pattern, remediation in SECRET_PATTERNS:
        if rule_id == "SEC-011":
            continue  # handled above by filename check
        compiled = re.compile(pattern, re.MULTILINE)
        for line_no, line_text in enumerate(lines, start=1):
            match = compiled.search(line_text)
            if match:
                # Redact the matched value for display
                matched_text = match.group(0)
                display = matched_text[:6] + "***" + matched_text[-4:] if len(matched_text) > 12 else "***"
                findings.append(Finding(
                    rule_id=rule_id,
                    severity=severity,
                    category="Secret Leakage",
                    file=file_path,
                    line=line_no,
                    match=display,
                    description=description,
                    remediation=remediation,
                ))

    return findings


def scan_staged_files(repo_root: str = ".") -> List[Finding]:
    """Scan all git-staged files for secrets."""
    import subprocess
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, cwd=repo_root,
    )
    staged = [f.strip() for f in result.stdout.splitlines() if f.strip()]
    all_findings: List[Finding] = []
    for rel_path in staged:
        full_path = os.path.join(repo_root, rel_path)
        if os.path.isfile(full_path):
            all_findings.extend(scan_file(full_path))
    return all_findings
