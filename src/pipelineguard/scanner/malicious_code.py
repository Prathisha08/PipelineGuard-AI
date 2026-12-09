"""
PipelineGuard AI - Module 2: Malicious Pull Request & Code Detection
Scans code and git diffs for backdoors, obfuscation, command injection,
data exfiltration, and unauthorized security bypasses.
"""

import ast
import re
from pathlib import Path
from typing import List, Tuple, Dict, Any, Optional

from .models import Finding


# ─── Malicious Code Heuristic Rules ──────────────────────────────────────────
# (rule_id, severity, category, description, pattern, remediation, confidence)

CODE_RULES: List[Tuple[str, str, str, str, str, str, str]] = [
    (
        "MAL-001", "CRITICAL", "Obfuscation",
        "Obfuscated dynamic code execution (eval with base64 / hex decode)",
        r"(?i)(?:eval|exec)\s*\(\s*(?:base64\.(?:b64decode|decodebytes)|b64decode|bytes\.fromhex|atob|Buffer\.from)\b",
        "Obfuscated eval is a hallmark of hidden malicious payloads. Remove and refactor into clear, inspectable code.",
        "HIGH",
    ),
    (
        "MAL-002", "CRITICAL", "Command Injection",
        "Shell execution concatenating dynamic string inputs",
        r"(?:subprocess\.(?:call|run|Popen|check_output)|os\.(?:system|popen))\s*\([^)]*\+[^)]*\)",
        "Pass arguments as a list of strings and set `shell=False` to prevent command injection.",
        "HIGH",
    ),
    (
        "MAL-003", "CRITICAL", "Backdoor / Reverse Shell",
        "Reverse shell or raw TCP socket creation pattern",
        r"(?:bash\s+-i\s*>&?\s*/dev/tcp/|mkfifo\s+/tmp/|nc(?:at)?\s+-e\s+/bin/(?:ba)?sh|socket\.socket\(\)\.connect\(\s*\(\s*['\"][0-9.]+|pty\.spawn\(['\"]/bin/)",
        "Critical backdoor pattern detected. Audit author history and quarantine changes immediately.",
        "CONFIRMED",
    ),
    (
        "MAL-004", "HIGH", "Exfiltration",
        "Sensitive credential exfiltration via HTTP request",
        r"(?:requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request\.urlopen|axios\.(?:get|post)|fetch)\s*\([^)]*(?:api_key|token|password|secret|environ|AWS_)[^)]*\)",
        "Audit external network calls to ensure secrets or environment variables are not being exfiltrated.",
        "MEDIUM",
    ),
    (
        "MAL-005", "HIGH", "Insecure Deserialization",
        "Unsafe pickle or YAML deserialization of untrusted data",
        r"(?:pickle\.(?:loads?|Unpickler)|yaml\.(?:load|unsafe_load)\s*\([^)]*(?!Loader=yaml\.SafeLoader)[^)]*\))",
        "Use safe serialization formats (JSON) or `yaml.safe_load()` to prevent arbitrary code execution.",
        "HIGH",
    ),
    (
        "MAL-006", "HIGH", "Cryptomining",
        "Cryptocurrency miner or mining pool signature",
        r"(?i)\b(?:stratum\+tcp://|xmr\.pool|cryptonight|coinhive|minergate|xmrig|moneroocean)\b",
        "Cryptocurrency mining code detected. Remove immediately.",
        "CONFIRMED",
    ),
    (
        "MAL-007", "MEDIUM", "Security Bypass",
        "SSL/TLS certificate verification disabled",
        r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]|InsecureRequestWarning|rejectUnauthorized:\s*false)",
        "Do not disable SSL verification in production code. This exposes connections to MITM attacks.",
        "HIGH",
    ),
    (
        "MAL-008", "MEDIUM", "CORS Misconfiguration",
        "Permissive CORS allowing arbitrary wildcard origin with credentials",
        r"(?i)(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin:\s*\*|cors\(origin:\s*true\))",
        "Specify explicit allowed origins rather than wildcard '*' when serving authenticated APIs.",
        "MEDIUM",
    ),
    (
        "MAL-009", "HIGH", "System File Access",
        "Attempt to read sensitive system configuration or shadow files",
        r"['\"]/(?:etc/(?:shadow|passwd|sudoers)|proc/self/environ)['\"]",
        "Access to system security files indicates unauthorized reconnaissance or privilege escalation.",
        "HIGH",
    ),
    (
        "MAL-010", "HIGH", "Obfuscation",
        "JavaScript String.fromCharCode / excessive hex escape obfuscation",
        r"(?:String\.fromCharCode\s*\(\s*(?:[0-9]{1,3}\s*,\s*){4,}|(?:\\x[0-9a-fA-F]{2}){8,})",
        "Hex/character code obfuscation detected. Review payload purpose before merging.",
        "MEDIUM",
    ),
]


def scan_code_content(content: str, file_path: str, is_diff: bool = False) -> List[Finding]:
    """Scan code content line by line for suspicious / malicious patterns."""
    findings: List[Finding] = []
    lines = content.splitlines()

    for line_idx, raw_line in enumerate(lines, 1):
        line = raw_line
        # If analyzing a git diff, only analyze added or modified lines starting with '+'
        if is_diff:
            if not line.startswith("+") or line.startswith("+++"):
                continue
            line = line[1:]

        stripped = line.strip()
        if not stripped:
            continue

        for rule_id, severity, category, desc, pattern, remediation, confidence in CODE_RULES:
            try:
                match = re.search(pattern, line)
                if match:
                    findings.append(Finding(
                        rule_id=rule_id,
                        severity=severity,
                        category=category,
                        module="malicious_code",
                        file=file_path,
                        line=line_idx,
                        match=match.group(0)[:60],
                        description=f"{desc}",
                        remediation=remediation,
                        confidence=confidence,
                        evidence=f"Line {line_idx}: {line.strip()[:100]}",
                        explanation=f"Heuristic detection identified potential {category.lower()} pattern. "
                                    f"Confidence: {confidence}. Ensure changes adhere to secure coding standards.",
                    ))
            except Exception:
                continue

    return findings


def scan_code_file(file_path: Path, repo_root: Optional[Path] = None) -> List[Finding]:
    """Scan a local source code file."""
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)

    # Only inspect source code files
    VALID_CODE_EXTS = {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".zsh",
        ".go", ".rs", ".java", ".rb", ".php", ".c", ".cpp", ".cs"
    }

    if file_path.suffix.lower() not in VALID_CODE_EXTS:
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return scan_code_content(content, rel_path, is_diff=False)
    except Exception:
        return []
