"""
PipelineGuard AI - Problem 2: Malicious Code in Pull Requests
Scans code diffs for dangerous patterns, obfuscated payloads, and backdoors.
"""

import re
import ast
from pathlib import Path
from typing import List
from .secrets_scanner import Finding


MALICIOUS_CODE_RULES = [
    {
        "id": "CODE-001",
        "severity": "CRITICAL",
        "description": "Obfuscated eval() with base64 or hex encoding",
        "pattern": r"eval\s*\(\s*(base64|b64|hex|decode|atob)",
        "remediation": "Obfuscated eval is a classic code injection technique. Remove this code immediately.",
    },
    {
        "id": "CODE-002",
        "severity": "CRITICAL",
        "description": "Subprocess or shell execution with untrusted input",
        "pattern": r"(subprocess\.(call|run|Popen)|os\.(system|popen))\s*\([^)]*\+",
        "remediation": "Never concatenate user input into shell commands. Use parameterized subprocess calls.",
    },
    {
        "id": "CODE-003",
        "severity": "CRITICAL",
        "description": "Data exfiltration via HTTP with sensitive variable names",
        "pattern": r"(requests\.(get|post)|urllib|httpx)\s*\(.*(secret|token|key|password|env|credential)",
        "remediation": "Verify what data is being sent and to which endpoint. This may indicate a data exfiltration payload.",
    },
    {
        "id": "CODE-004",
        "severity": "HIGH",
        "description": "Dynamic import of module via string (potential obfuscation)",
        "pattern": r"(__import__|importlib\.import_module)\s*\(['\"]",
        "remediation": "Dynamic imports can hide malicious module loading. Review what module is being loaded.",
    },
    {
        "id": "CODE-005",
        "severity": "HIGH",
        "description": "Pickle deserialization of untrusted data",
        "pattern": r"pickle\.(load|loads|Unpickler)",
        "remediation": "Pickle can execute arbitrary code. Use JSON or other safe serialization formats.",
    },
    {
        "id": "CODE-006",
        "severity": "HIGH",
        "description": "JavaScript eval() with dynamic content",
        "pattern": r"eval\s*\([^)]{0,5}(window\.|document\.|location\.|btoa|atob|String\.fromCharCode)",
        "remediation": "Avoid eval() with dynamic content. Use safer alternatives like JSON.parse().",
    },
    {
        "id": "CODE-007",
        "severity": "HIGH",
        "description": "Crypto miner or mining pool reference",
        "pattern": r"(stratum\+tcp|minexmr|coinhive|cryptonight|monero|xmrig)",
        "remediation": "Crypto miner detected. Remove immediately and audit all recent changes.",
    },
    {
        "id": "CODE-008",
        "severity": "MEDIUM",
        "description": "Suspicious typosquatting import (common attack vector)",
        "pattern": r"(import|from|require)\s+(requesets|reqeusts|urllib3s|colourama|colourama|numpyy|pandaas|djang0|flask2|request5)",
        "remediation": "Verify package name spelling. Typosquatted packages are a common supply chain attack.",
    },
    {
        "id": "CODE-009",
        "severity": "MEDIUM",
        "description": "File system write to sensitive system paths",
        "pattern": r"open\s*\(['\"]/(etc|root|home|var/log|usr/bin|usr/local/bin|tmp/)",
        "remediation": "Writing to system paths from application code is suspicious. Review this change carefully.",
    },
    {
        "id": "CODE-010",
        "severity": "MEDIUM",
        "description": "Sleep/delay pattern (potential C2 beacon timing)",
        "pattern": r"(time\.sleep|setTimeout|setInterval)\s*\(\s*\d{4,}",
        "remediation": "Long sleep timers combined with network calls may indicate C2 beacon behavior.",
    },
]

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".rb", ".php",
    ".go", ".java", ".cs", ".sh", ".bash", ".zsh",
}


def scan_code_file(file_path: str) -> List[Finding]:
    """Scan a source code file for malicious patterns."""
    findings: List[Finding] = []
    path = Path(file_path)

    if path.suffix.lower() not in CODE_EXTENSIONS:
        return findings

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return findings

    lines = content.splitlines()

    for rule in MALICIOUS_CODE_RULES:
        compiled = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
        for line_no, line_text in enumerate(lines, start=1):
            if compiled.search(line_text):
                findings.append(Finding(
                    rule_id=rule["id"],
                    severity=rule["severity"],
                    category="Malicious Code",
                    file=file_path,
                    line=line_no,
                    match=line_text.strip()[:80],
                    description=rule["description"],
                    remediation=rule["remediation"],
                ))

    # Python AST-level analysis
    if path.suffix == ".py":
        try:
            tree = ast.parse(content)
            findings.extend(_ast_analysis(tree, file_path))
        except SyntaxError:
            pass

    return findings


def _ast_analysis(tree: ast.AST, file_path: str) -> List[Finding]:
    """Deep AST analysis for Python files."""
    findings: List[Finding] = []

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node):
            # Detect exec() with non-literal argument
            if isinstance(node.func, ast.Name) and node.func.id == "exec":
                if node.args and not isinstance(node.args[0], ast.Constant):
                    findings.append(Finding(
                        rule_id="CODE-011",
                        severity="CRITICAL",
                        category="Malicious Code",
                        file=file_path,
                        line=node.lineno,
                        match=f"exec() at line {node.lineno}",
                        description="exec() called with dynamic argument — potential code injection.",
                        remediation="Remove exec() or replace with safe alternatives. exec() with dynamic input is extremely dangerous.",
                    ))
            self.generic_visit(node)

    Visitor().visit(tree)
    return findings


def scan_staged_code(repo_root: str = ".") -> List[Finding]:
    """Scan all staged code files for malicious patterns."""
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
        if os.path.isfile(full_path):
            all_findings.extend(scan_code_file(full_path))
    return all_findings
