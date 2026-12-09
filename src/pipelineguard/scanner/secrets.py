"""
PipelineGuard AI - Module 1: Secret Leakage Detection
Performs pattern matching, high-entropy Shannon analysis, and sensitive file checks.
Strictly masks all matched secrets before any storage, display, or processing.
"""

import math
import os
import re
from pathlib import Path
from typing import List, Tuple, Dict, Any, Optional

from .models import Finding


# ─── Secret Rules Definition ──────────────────────────────────────────────────
# Format: (rule_id, severity, category, description, regex, remediation, check_entropy)

SECRET_RULES: List[Tuple[str, str, str, str, str, str, bool]] = [
    # AWS
    (
        "SEC-001", "CRITICAL", "Cloud Credential",
        "AWS Access Key ID",
        r"(?<![A-Z0-9])(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
        "Revoke and rotate this AWS access key immediately in AWS IAM. Use IAM Roles or AWS Secrets Manager.",
        False,
    ),
    (
        "SEC-002", "CRITICAL", "Cloud Credential",
        "AWS Secret Access Key",
        r"(?i)(?:aws[_\-\s]*secret[_\-\s]*(?:access)?[_\-\s]*key|aws_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        "Rotate the key immediately in AWS IAM Console. Never hardcode AWS secret keys.",
        True,
    ),

    # GitHub
    (
        "SEC-003", "CRITICAL", "API Token",
        "GitHub Personal Access Token (Legacy / Classic)",
        r"(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36})",
        "Revoke token immediately at https://github.com/settings/tokens and use fine-grained GitHub Secrets.",
        False,
    ),
    (
        "SEC-004", "CRITICAL", "API Token",
        "GitHub Fine-Grained Personal Access Token",
        r"github_pat_[A-Za-z0-9_]{82}",
        "Revoke fine-grained PAT at GitHub Settings -> Developer Settings -> Personal access tokens.",
        False,
    ),

    # Cryptographic Keys
    (
        "SEC-005", "CRITICAL", "Private Key",
        "Private Cryptographic Key",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        "Never commit private keys. Remove immediately from git history and regenerate key pair.",
        False,
    ),

    # Google Cloud
    (
        "SEC-006", "HIGH", "Cloud Credential",
        "Google Cloud API Key",
        r"AIza[0-9A-Za-z\-_]{35}",
        "Restrict API key permissions in Google Cloud Console and store in secret environment variables.",
        False,
    ),
    (
        "SEC-007", "CRITICAL", "Cloud Credential",
        "GCP Service Account Private Key ID",
        r'\"private_key\":\s*\"-----BEGIN PRIVATE KEY-----\\n[A-Za-z0-9+/=\\n]+',
        "Revoke service account key in GCP IAM & Admin Console.",
        False,
    ),

    # Slack & Discord
    (
        "SEC-008", "HIGH", "API Token",
        "Slack Bot / User Token",
        r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
        "Revoke the Slack token at https://api.slack.com/apps and move to environment variables.",
        False,
    ),
    (
        "SEC-009", "MEDIUM", "Webhook URL",
        "Slack Webhook URL",
        r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8,12}/[a-zA-Z0-9_]{24}",
        "Regenerate webhook in Slack and inject via runtime environment variables.",
        False,
    ),

    # Stripe
    (
        "SEC-010", "CRITICAL", "Payment Gateway",
        "Stripe Live Secret Key",
        r"sk_live_[0-9a-zA-Z]{24,34}",
        "Rotate Stripe live key in Stripe Dashboard immediately to prevent unauthorized charges.",
        False,
    ),
    (
        "SEC-011", "MEDIUM", "Payment Gateway",
        "Stripe Restricted / Webhook Key",
        r"(rk_live_[0-9a-zA-Z]{24,34}|whsec_[0-9a-zA-Z]{32})",
        "Rotate restricted key or webhook secret in Stripe Dashboard.",
        False,
    ),

    # OpenAI & AI Providers
    (
        "SEC-012", "HIGH", "AI Provider",
        "OpenAI API Key",
        r"sk-[A-Za-z0-9]{20,48}|sk-proj-[A-Za-z0-9_-]{40,120}",
        "Revoke key at https://platform.openai.com/api-keys and store in OPENAI_API_KEY env var.",
        False,
    ),
    (
        "SEC-013", "HIGH", "AI Provider",
        "Anthropic API Key",
        r"sk-ant-[a-zA-Z0-9\-_]{40,100}",
        "Revoke key in Anthropic Console and use environment variable ANTHROPIC_API_KEY.",
        False,
    ),

    # Database URLs
    (
        "SEC-014", "HIGH", "Database",
        "Database Connection String with Credentials",
        r"(?i)(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|mssql):\/\/[^:\s]+:([^@\s]+)@[a-zA-Z0-9.-]+",
        "Extract database credentials into DATABASE_URL environment variables. Never hardcode in code.",
        False,
    ),

    # JWT Secrets / Tokens
    (
        "SEC-015", "HIGH", "Authentication",
        "JSON Web Token (JWT) or Bearer Token",
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "Do not hardcode live JWTs. Store secret signing keys in Vault and generate tokens dynamically.",
        False,
    ),

    # Generic Hardcoded Passwords (Context-Aware Regex + Entropy Scoring)
    (
        "SEC-016", "HIGH", "Password",
        "Hardcoded Password in Code",
        r"(?i)(?:password|passwd|pwd|passphrase|db_pass(?:word)?|admin_pass(?:word)?|user_pass(?:word)?|auth_pass(?:word)?)\s*[:=]\s*['\"]([^'\"]{4,})['\"]",
        "Use environment variables (e.g. `os.environ.get('DB_PASSWORD')`) or a secrets manager. Never hardcode passwords in source code.",
        False,
    ),

    # High-Entropy Generic Secret / API Token
    (
        "SEC-020", "HIGH", "Generic Secret",
        "High-Entropy Generic API Key / Secret Token",
        r"(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.+=/]{16,})['\"]",
        "Move sensitive keys and tokens to environment variables or a secrets vault.",
        True,
    ),

    # Environment Credential (.env or configuration syntax)
    (
        "SEC-021", "HIGH", "Password",
        "Hardcoded Environment Password / Database Secret",
        r"(?i)(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|DATABASE_PASSWORD|REDIS_PASSWORD|SECRET_KEY|DB_PASSWORD)\s*=\s*['\"]?([A-Za-z0-9!@#$%^&*()_+=\-`~\[\]{}|:;<>?,./]{5,})['\"]?",
        "Store production database passwords in a secret vault or inject via Docker/Kubernetes secrets.",
        False,
    ),

    # SendGrid / Twilio
    (
        "SEC-017", "HIGH", "API Token",
        "SendGrid API Key",
        r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        "Revoke SendGrid API key at https://app.sendgrid.com/settings/api_keys.",
        False,
    ),
    (
        "SEC-018", "HIGH", "API Token",
        "Twilio Account Auth Token",
        r"(?i)twilio[_\-\s]*auth[_\-\s]*token\s*[:=]\s*['\"][0-9a-fA-F]{32}['\"]",
        "Rotate Twilio token in Twilio Console.",
        False,
    ),
]

# Sensitive files that should never be in git
SENSITIVE_FILES = {
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "credentials.json", "client_secret.json", "service-account.json",
    "id_rsa.pub", "known_hosts", "authorized_keys",
}

SENSITIVE_EXTENSIONS = {".pem", ".p12", ".pfx", ".key", ".pkcs12", ".kdbx"}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".pdf", ".zip", ".tar",
    ".gz", ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".iso"
}


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy to measure randomness in token strings."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts: Dict[str, int] = {}
    for char in data:
        counts[char] = counts.get(char, 0) + 1
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def mask_secret(secret_str: str) -> str:
    """
    Mask a detected secret so that actual credentials are NEVER leaked into logs,
    reports, or AI prompts.
    """
    if not secret_str:
        return "[REDACTED]"
    clean = secret_str.strip("'\"")
    length = len(clean)
    if length <= 8:
        return "*" * length
    if length <= 16:
        return clean[:2] + ("*" * (length - 4)) + clean[-2:]
    return clean[:4] + ("*" * (length - 8)) + clean[-4:]


def is_binary_file(file_path: Path) -> bool:
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(4096)
            return b"\x00" in chunk
    except Exception:
        return True


COMMON_PLACEHOLDERS = {
    "placeholder", "changeme", "example", "xxxx", "your_password",
    "password", "none", "null", "undefined", "dummy", "fake", "temp",
    "<password>", "todo", "sample", "pass", "xxx", "your_password_here",
    "your_gmail_password_here", "your_api_key_here", "your_secret_here",
    "your_token_here", "your_key_here", "secret_here"
}


def scan_content_for_secrets(content: str, file_path: str, allowlist: Optional[List[str]] = None) -> List[Finding]:
    """
    Scan string content for secrets using Regex Patterns + Shannon Entropy + Context Scoring.
    """
    findings: List[Finding] = []
    lines = content.splitlines()

    for line_idx, line in enumerate(lines, 1):
        stripped = line.strip()
        # Ignore non-assignment comments
        if stripped.startswith("#") and ("=" not in stripped and ":" not in stripped):
            continue

        for rule_id, severity, category, desc, pattern, remediation, req_entropy in SECRET_RULES:
            try:
                for match in re.finditer(pattern, line):
                    secret_val = match.group(0)
                    
                    # For password and generic token assignment rules, extract the actual secret literal
                    if rule_id in {"SEC-016", "SEC-020", "SEC-021", "SEC-002"} and match.groups():
                        extracted = match.group(1).strip()
                    else:
                        extracted = secret_val.strip()

                    # Filter out common placeholders and template variables
                    clean_extracted = extracted.strip("'\"")
                    clean_lower = clean_extracted.lower()

                    if clean_lower in COMMON_PLACEHOLDERS:
                        continue
                    if clean_lower.startswith(("your_", "my_", "example_", "sample_")) or clean_lower.endswith(("_here", "_placeholder", "_example", "_sample")):
                        continue
                    if clean_lower in {"", '""', "''", "true", "false", "none", "null"}:
                        continue
                    if clean_extracted.startswith(("${", "os.environ", "process.env", "<", "{{")):
                        continue

                    # Skip generic password and token assignment rules in template / example files
                    norm_path = file_path.replace("\\", "/").lower()
                    is_example_file = any(norm_path.endswith(ext) for ext in [".example", ".sample", ".template", ".env.example", ".env.sample"])
                    if is_example_file and rule_id in {"SEC-016", "SEC-019", "SEC-020", "SEC-021", "SEC-022"}:
                        continue

                    # Context & Entropy Analysis
                    entropy = shannon_entropy(clean_extracted)

                    # For generic tokens (SEC-020), require entropy >= 3.0
                    if req_entropy and entropy < 2.9:
                        continue

                    # For passwords (SEC-016, SEC-021), evaluate password complexity context:
                    sev = severity
                    if rule_id in {"SEC-016", "SEC-021"}:
                        # If password is long (> 10 chars) or high entropy (> 3.0), mark as CRITICAL!
                        if len(clean_extracted) >= 10 and entropy >= 3.0:
                            sev = "CRITICAL"
                        else:
                            sev = "HIGH"

                    # Mask secret for report
                    masked = mask_secret(clean_extracted)

                    finding = Finding(
                        rule_id=rule_id,
                        severity=sev,
                        category=category,
                        module="secrets",
                        file=file_path,
                        line=line_idx,
                        match=masked,
                        description=f"Secret detected: {desc} (Entropy: {entropy:.2f} bits)",
                        remediation=remediation,
                        confidence="CONFIRMED" if rule_id in {"SEC-001", "SEC-003", "SEC-005"} else "HIGH",
                        evidence=f"Line {line_idx}: {line[:match.start()]}{masked}{line[match.end():]}".strip(),
                        explanation=f"A hardcoded credential ({desc}) with Shannon entropy of {entropy:.2f} bits was discovered. If pushed to GitHub, bots can extract and exploit it within seconds.",
                    )

                    # Check allowlist
                    if allowlist and finding.fingerprint in allowlist:
                        finding.suppressed = True
                        finding.suppression_reason = "Allowlisted via config"

                    findings.append(finding)
            except Exception:
                continue

    return findings


def scan_file(file_path: Path, repo_root: Optional[Path] = None, allowlist: Optional[List[str]] = None) -> List[Finding]:
    """Scan a local physical file for secrets and sensitive filename violations."""
    findings: List[Finding] = []
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)

    # 1. Check filename and extensions
    file_name = file_path.name
    if file_name in SENSITIVE_FILES or file_path.suffix.lower() in SENSITIVE_EXTENSIONS:
        is_ignored = False
        if repo_root:
            gitignore_path = repo_root / ".gitignore"
            if gitignore_path.is_file():
                try:
                    glines = [l.strip() for l in gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()]
                    if file_name in glines or f"/{file_name}" in glines or f"*{file_path.suffix.lower()}" in glines:
                        is_ignored = True
                except Exception:
                    pass
        if not is_ignored:
            findings.append(Finding(
                rule_id="SEC-019",
                severity="CRITICAL",
                category="Sensitive File",
                module="secrets",
                file=rel_path,
                line=1,
                match=file_name,
                description=f"Sensitive credential file '{file_name}' must not be committed to Git.",
                remediation=f"Add '{file_name}' to .gitignore immediately. Provide a sanitized template like '.env.example' instead.",
                confidence="CONFIRMED",
                evidence=f"Committed file name: {file_name}",
                explanation="Committing sensitive files like .env or private key pairs exposes all secrets and environment configurations to anyone with repository access.",
            ))

    if is_binary_file(file_path):
        return findings

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_content_for_secrets(content, rel_path, allowlist=allowlist))
    except Exception:
        pass

    return findings
