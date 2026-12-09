"""
PipelineGuard AI - Problem 3 & 6: Dependency Scanner
Detects known-vulnerable, malicious, or outdated third-party dependencies.
"""

import json
import re
import tomllib
from pathlib import Path
from typing import List, Dict, Any, Optional
from .secrets_scanner import Finding


# Simulated known-bad packages database (in production: fetch from OSV, Snyk, GitHub Advisory DB)
KNOWN_VULNERABLE_PACKAGES: Dict[str, Dict[str, Any]] = {
    "requests": {"safe_version": "2.31.0", "cve": "CVE-2023-32681", "severity": "MEDIUM", "description": "Proxy-Auth header leak on redirect"},
    "pillow": {"safe_version": "10.0.0", "cve": "CVE-2023-44271", "severity": "HIGH", "description": "Uncontrolled resource consumption in PIL ImageFont"},
    "cryptography": {"safe_version": "41.0.4", "cve": "CVE-2023-49083", "severity": "HIGH", "description": "NULL pointer dereference in PKCS12 parsing"},
    "setuptools": {"safe_version": "65.5.1", "cve": "CVE-2022-40897", "severity": "MEDIUM", "description": "ReDoS in package_index module"},
    "urllib3": {"safe_version": "2.0.7", "cve": "CVE-2023-45803", "severity": "MEDIUM", "description": "Redirect request body not removed on cross-origin redirect"},
    "paramiko": {"safe_version": "3.4.0", "cve": "CVE-2023-48795", "severity": "HIGH", "description": "Prefix truncation attack on binary protocols (Terrapin)"},
    "pyyaml": {"safe_version": "6.0.1", "cve": "CVE-2020-14343", "severity": "CRITICAL", "description": "Arbitrary code execution via yaml.load()"},
    "flask": {"safe_version": "2.3.2", "cve": "CVE-2023-30861", "severity": "HIGH", "description": "Session cookie sent in plaintext over HTTP"},
    "django": {"safe_version": "4.2.7", "cve": "CVE-2023-43665", "severity": "HIGH", "description": "DoS via Header Injection in EmailMessage"},
    "lodash": {"safe_version": "4.17.21", "cve": "CVE-2021-23337", "severity": "HIGH", "description": "Command injection via Template"},
    "axios": {"safe_version": "1.6.0", "cve": "CVE-2023-45857", "severity": "MEDIUM", "description": "CSRF token leak via referer header"},
    "log4j": {"safe_version": "2.17.1", "cve": "CVE-2021-44228", "severity": "CRITICAL", "description": "Log4Shell: Remote code execution via JNDI lookup"},
    "moment": {"safe_version": "2.29.4", "cve": "CVE-2022-31129", "severity": "HIGH", "description": "ReDoS via specific locale strings"},
    "minimist": {"safe_version": "1.2.6", "cve": "CVE-2021-44906", "severity": "CRITICAL", "description": "Prototype pollution"},
    "tar": {"safe_version": "6.1.9", "cve": "CVE-2021-37713", "severity": "HIGH", "description": "Path traversal via crafted archive"},
}

# Typosquatted / malicious packages
MALICIOUS_PACKAGES = {
    "colourama", "requesets", "reqeusts", "urllib3s", "numpyy", "pandaas",
    "djang0", "flask2", "request5", "python-dateutils", "dateutil2",
    "pyflakes2", "setup-tools", "setuptools2", "beautifulsoup", "bs5",
}


def _parse_version(version_str: str) -> Optional[tuple]:
    """Parse version string to comparable tuple."""
    version_str = re.sub(r"[^0-9.]", "", version_str)
    parts = version_str.split(".")
    try:
        return tuple(int(p) for p in parts[:3])
    except ValueError:
        return None


def _is_version_vulnerable(installed: str, safe: str) -> bool:
    """Return True if installed version is older than safe version."""
    iv = _parse_version(installed)
    sv = _parse_version(safe)
    if iv is None or sv is None:
        return False
    return iv < sv


def _check_package(name: str, version: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    name_lower = name.lower()

    # Malicious package check
    if name_lower in MALICIOUS_PACKAGES:
        findings.append(Finding(
            rule_id="DEP-001",
            severity="CRITICAL",
            category="Malicious Dependency",
            file=file_path,
            line=0,
            match=f"{name}=={version}",
            description=f"'{name}' is a known typosquatted or malicious package.",
            remediation=f"Remove '{name}' immediately. Check if you meant a similar legitimate package.",
        ))
        return findings

    # Vulnerable version check
    if name_lower in KNOWN_VULNERABLE_PACKAGES:
        info = KNOWN_VULNERABLE_PACKAGES[name_lower]
        if _is_version_vulnerable(version, info["safe_version"]):
            findings.append(Finding(
                rule_id="DEP-002",
                severity=info["severity"],
                category="Vulnerable Dependency",
                file=file_path,
                line=0,
                match=f"{name}=={version}",
                description=f"{info['cve']}: {info['description']}",
                remediation=f"Upgrade {name} to >= {info['safe_version']}. Run: pip install --upgrade {name}",
            ))

    return findings


def scan_requirements_txt(file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        content = Path(file_path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return findings

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"([A-Za-z0-9_\-\.]+)\s*[=<>!~]{1,2}\s*([0-9][^\s;#]*)", line)
        if match:
            name, version = match.group(1), match.group(2)
            findings.extend(_check_package(name, version, file_path))

    return findings


def scan_package_json(file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        data = json.loads(Path(file_path).read_text(encoding="utf-8"))
    except Exception:
        return findings

    all_deps = {}
    all_deps.update(data.get("dependencies", {}))
    all_deps.update(data.get("devDependencies", {}))

    for name, version in all_deps.items():
        clean_version = version.lstrip("^~>=<")
        findings.extend(_check_package(name, clean_version, file_path))

    return findings


def scan_pyproject_toml(file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        with open(file_path, "rb") as f:
            data = tomllib.load(f)
    except Exception:
        return findings

    deps = data.get("project", {}).get("dependencies", [])
    for dep in deps:
        match = re.match(r"([A-Za-z0-9_\-\.]+)\s*[>=<]{1,2}\s*([0-9][^\s,]*)", dep)
        if match:
            name, version = match.group(1), match.group(2)
            findings.extend(_check_package(name, version, file_path))

    return findings


def scan_staged_dependencies(repo_root: str = ".") -> List[Finding]:
    """Scan all staged dependency manifests."""
    import subprocess
    import os
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, cwd=repo_root,
    )
    staged = [f.strip() for f in result.stdout.splitlines() if f.strip()]
    all_findings: List[Finding] = []

    scanners = {
        "requirements.txt": scan_requirements_txt,
        "requirements-dev.txt": scan_requirements_txt,
        "requirements-prod.txt": scan_requirements_txt,
        "package.json": scan_package_json,
        "pyproject.toml": scan_pyproject_toml,
    }

    for rel_path in staged:
        file_name = Path(rel_path).name
        if file_name in scanners:
            full_path = os.path.join(repo_root, rel_path)
            if os.path.isfile(full_path):
                all_findings.extend(scanners[file_name](full_path))

    return all_findings
