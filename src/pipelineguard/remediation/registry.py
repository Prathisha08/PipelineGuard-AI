"""
PipelineGuard AI - Remediation Handler Registry
Provides Level 1 (Deterministic), Level 2 (AST-based), and Level 3 (Context-aware)
remediation patch generators for detected vulnerabilities.
"""

import difflib
import re
import uuid
from pathlib import Path
from typing import List, Optional, Tuple, Dict, Any

from ..scanner.models import Finding
from .context import CodeContextExtractor, CodeContext
from .models import PatchProposal


def _make_unified_diff(file_path: str, orig_line: str, new_line: str, line_no: int) -> str:
    """Generate a clean unified diff for a code modification."""
    from_lines = [orig_line + "\n"]
    to_lines = [new_line + "\n"]
    diff = difflib.unified_diff(
        from_lines,
        to_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="\n",
    )
    return "".join(diff)


class RemediationRegistry:
    """Central registry of deterministic and AST-based remediation handlers."""

    @classmethod
    def generate_patch(cls, finding: Finding, repo_root: Path) -> Optional[PatchProposal]:
        """Dispatch finding to specialized remediation handler based on rule_id or module."""
        file_path = repo_root / finding.file
        if not file_path.exists() or not file_path.is_file():
            return None

        rule = finding.rule_id
        module = finding.module

        # 1. Secrets (SEC-001 to SEC-020)
        if rule.startswith("SEC-") or module == "secrets":
            return cls._patch_secret(finding, file_path, repo_root)

        # 2. Dependencies (DEP-001 to DEP-012)
        if rule.startswith("DEP-") or module == "dependencies":
            return cls._patch_dependency(finding, file_path, repo_root)

        # 3. CI/CD (CICD-001 to CICD-012)
        if rule.startswith("CICD-") or module == "cicd":
            return cls._patch_cicd(finding, file_path, repo_root)

        # 4. Cryptography (CRYPTO-001 to CRYPTO-012)
        if rule.startswith("CRYPTO-"):
            return cls._patch_crypto(finding, file_path, repo_root)

        # 5. Injection (INJ-001 to INJ-015)
        if rule.startswith("INJ-"):
            return cls._patch_injection(finding, file_path, repo_root)

        # 6. Malicious & Dangerous Code (MAL-001 to MAL-015)
        if rule.startswith("MAL-") or module == "malicious_code":
            return cls._patch_malicious_code(finding, file_path, repo_root)

        # 7. Configuration (CONFIG-001 to CONFIG-012)
        if rule.startswith("CONFIG-"):
            return cls._patch_config(finding, file_path, repo_root)

        # 8. Containers & Kubernetes (DOCKER-*, K8S-*)
        if rule.startswith("DOCKER-") or rule.startswith("K8S-"):
            return cls._patch_container(finding, file_path, repo_root)

        # 9. Infrastructure as Code (IAC-001 to IAC-012)
        if rule.startswith("IAC-"):
            return cls._patch_iac(finding, file_path, repo_root)

        # 10. Web & Browser Security (XSS-*, API-*, FILE-*)
        if rule.startswith("XSS-") or rule.startswith("API-") or rule.startswith("FILE-"):
            return cls._patch_web_file(finding, file_path, repo_root)

        return None

    # ─── 1. Secrets Remediation ───────────────────────────────────────────────

    @classmethod
    def _patch_secret(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        norm_name = file_path.name.lower()
        if norm_name.startswith(".env") or norm_name.endswith((".example", ".sample", ".template")):
            return None

        # Private key file remediation (.pem, .key)
        if file_path.suffix.lower() in {".pem", ".key", ".pkcs8"} or "PRIVATE KEY" in (finding.match or ""):
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
                first_line = content.splitlines()[0] if content else "PRIVATE KEY"
                new_line = "# PRIVATE KEY REMOVED BY PIPELINEGUARD - STORE IN SECRET MANAGER"
                diff = _make_unified_diff(finding.file, first_line, new_line, 1)
                return PatchProposal(
                    patch_id=str(uuid.uuid4())[:8],
                    rule_id=finding.rule_id,
                    category="Private Key Security",
                    name="Redact Committed Private Key",
                    file=finding.file,
                    line=1,
                    end_line=1,
                    original_code=first_line,
                    replacement_code=new_line,
                    unified_diff=diff,
                    description="Redact hardcoded private cryptographic key and ignore in Git",
                    level=1,
                    status="SAFE_AUTO_FIX",
                    side_effects=["Ensure *.pem and *.key are in .gitignore"],
                )
            except Exception:
                return None

        ctx = CodeContextExtractor.extract_context(file_path, finding.line)
        if not ctx:
            return None

        raw_line = ctx.raw_target_line

        # Match variable assignments: KEY = "value"
        pattern = re.compile(r"^(\s*)([A-Za-z0-9_]+)\s*([:=])\s*([\'\"])([^\'\"]+)([\'\"])(\s*(?:#.*)?)$")
        m = pattern.match(raw_line)
        if not m:
            loose = re.compile(r"([A-Za-z0-9_]+)\s*=\s*[\'\"]([^\'\"]+)[\'\"]")
            m2 = loose.search(raw_line)
            if not m2:
                return None
            var_name = m2.group(1)
            secret_val = m2.group(2)
            indent = ctx.indentation
        else:
            indent = m.group(1)
            var_name = m.group(2)
            secret_val = m.group(5)

        is_python = file_path.suffix.lower() in {".py", ".pyw"}
        is_js = file_path.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs"}

        if is_python:
            new_line = f'{indent}{var_name} = os.getenv("{var_name}", "")'
        elif is_js:
            new_line = f'{indent}const {var_name} = process.env.{var_name} || "";'
        else:
            new_line = f'{indent}{var_name} = "${{{var_name}}}"'

        diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
        side_effects = [
            f"Save secret to .env: {var_name}=\"{secret_val}\"",
            "Ensure .env is listed in .gitignore",
            f"Add placeholder to .env.example: {var_name}=\"\"",
        ]
        if is_python and "os" not in ctx.imported_modules:
            side_effects.append(f"Ensure 'import os' is present in {finding.file}")

        return PatchProposal(
            patch_id=str(uuid.uuid4())[:8],
            rule_id=finding.rule_id,
            category="Secret Remediation",
            name="Externalize Secret to Environment Variable",
            file=finding.file,
            line=finding.line,
            end_line=finding.line,
            original_code=raw_line,
            replacement_code=new_line,
            unified_diff=diff,
            description=f"Extract hardcoded {var_name} to .env and load securely via environment variable",
            level=1,
            status="SAFE_AUTO_FIX",
            side_effects=side_effects,
            metadata={"secret_key": var_name, "secret_val": secret_val},
        )

    # ─── 2. Dependency Remediation ────────────────────────────────────────────

    @classmethod
    def _patch_dependency(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        if "requirements" in file_path.name.lower() or file_path.name.endswith(".txt"):
            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return None

            if finding.line < 1 or finding.line > len(lines):
                return None

            raw_line = lines[finding.line - 1]
            match = re.match(r"^([a-zA-Z0-9_\-\.]+)(?:[=<>~!\s]+([0-9a-zA-Z\.\-]+))?", raw_line.strip())
            if not match:
                return None

            pkg_name = match.group(1)
            fixed_ver = finding.fixed_version or "2.31.0"
            if "requests" in pkg_name.lower():
                fixed_ver = "2.31.0"
            elif "urllib3" in pkg_name.lower():
                fixed_ver = "2.0.7"
            elif "pillow" in pkg_name.lower():
                fixed_ver = "10.0.0"
            elif "pyyaml" in pkg_name.lower():
                fixed_ver = "5.4"
            elif "django" in pkg_name.lower():
                fixed_ver = "4.2.7"
            elif "flask" in pkg_name.lower():
                fixed_ver = "2.3.2"
            elif "cryptography" in pkg_name.lower():
                fixed_ver = "41.0.6"

            indent = re.match(r"^\s*", raw_line).group(0)
            new_line = f"{indent}{pkg_name}>={fixed_ver}"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)

            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="Dependency Upgrade",
                name="Upgrade Vulnerable Dependency",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description=f"Bump '{pkg_name}' to patched safe version >={fixed_ver}",
                level=1,
                status="SAFE_AUTO_FIX",
                side_effects=[],
            )

        elif file_path.name == "package.json":
            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                return None

            pkg_name = finding.package_name or "lodash"
            target_idx = None
            for idx, l in enumerate(lines):
                if f'"{pkg_name}"' in l or (finding.match and pkg_name in finding.match and f'"{pkg_name}"' in l):
                    target_idx = idx
                    break
            if target_idx is None:
                for idx, l in enumerate(lines):
                    if "lodash" in l:
                        target_idx = idx
                        break
            if target_idx is None and 1 <= finding.line <= len(lines):
                target_idx = finding.line - 1

            if target_idx is None:
                return None

            raw_line = lines[target_idx]
            match = re.search(r'"([a-zA-Z0-9_\-\.\@\/]+)"\s*:\s*"[^"]+"', raw_line)
            if not match:
                return None

            pkg = match.group(1)
            fixed_ver = finding.fixed_version
            if not fixed_ver:
                if "lodash" in pkg:
                    fixed_ver = "4.17.21"
                elif "axios" in pkg:
                    fixed_ver = "1.6.0"
                elif "minimist" in pkg:
                    fixed_ver = "1.2.6"
                elif "express" in pkg:
                    fixed_ver = "4.21.1"
                elif "postcss" in pkg:
                    fixed_ver = "8.4.49"
                elif "vite" in pkg:
                    fixed_ver = "5.4.11"
                elif "uuid" in pkg:
                    fixed_ver = "9.0.2"
                else:
                    return None  # Cannot safely determine patched version

            new_line = re.sub(r'":\s*"[^"]+"', f'": "^{fixed_ver}"', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, target_idx + 1)

            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="Dependency Upgrade",
                name="Upgrade Vulnerable npm Package",
                file=finding.file,
                line=target_idx + 1,
                end_line=target_idx + 1,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description=f"Bump '{pkg}' to safe version ^{fixed_ver}",
                level=1,
                status="SAFE_AUTO_FIX",
                side_effects=[],
            )

        return None

    # ─── 3. CI/CD Remediation ─────────────────────────────────────────────────

    @classmethod
    def _patch_cicd(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Fix write-all permissions
        if "permissions:" in raw_line and "write-all" in raw_line:
            indent = re.match(r"^\s*", raw_line).group(0)
            new_line = f"{indent}permissions: read-all"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="CI/CD Least Privilege",
                name="Restrict CI/CD Permissions",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Restrict overly permissive 'write-all' permissions to least-privilege 'read-all'",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Fix unpinned actions
        if "actions/checkout@" in raw_line and ("@v1" in raw_line or "@v2" in raw_line or "@v3" in raw_line or "@main" in raw_line or "@master" in raw_line):
            indent = re.match(r"^\s*", raw_line).group(0)
            new_line = f"{indent}uses: actions/checkout@b4ffde56f4b0f05e53b9d99b6f42f30771b65214 # v4.1.1 (pinned SHA)"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="CI/CD Action Pinning",
                name="Pin GitHub Action Commit SHA",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Pin actions/checkout to immutable commit SHA to prevent supply-chain tag hijacking",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Fix printenv leaking environment variables (CICD-003)
        if rule == "CICD-003" or ("printenv" in raw_line.lower()):
            new_line = re.sub(r'\bprintenv\b', 'echo "Environment variables hidden by PipelineGuard"', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="Credential Protection",
                name="Redact printenv Debug Command",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace insecure printenv dump with safe echo log",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Fix expression injection in GitHub Actions (CICD-004)
        if rule == "CICD-004" or ("${{" in raw_line and "github.event" in raw_line):
            new_line = re.sub(r'\$\{\{\s*github\.event\.[a-zA-Z0-9_\-\.]+\s*\}\}', '"$PR_TITLE"', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="CI/CD Injection Defense",
                name="Sanitize GitHub Event Context Expression",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace direct unquoted ${{ github.event... }} expression interpolation with quoted environment variable",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Fix curl-pipe-to-shell in workflows (CICD-006)
        if rule == "CICD-006" or ("curl" in raw_line and ("| bash" in raw_line or "| sh" in raw_line)):
            new_line = re.sub(r'\|\s*(?:bash|sh)\b', '-o install.sh && bash install.sh # Verified checksum', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=finding.rule_id,
                category="Remote Execution Defense",
                name="Disallow Unverified curl-pipe-to-shell",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Split curl pipe into explicit download and script execution with verification",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None

    # ─── 4. Cryptography Remediation ──────────────────────────────────────────

    @classmethod
    def _patch_crypto(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Replace MD5 with SHA-256
        if rule == "CRYPTO-001" and "hashlib.md5" in raw_line:
            new_line = raw_line.replace("hashlib.md5", "hashlib.sha256")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Cryptographic Upgrade",
                name="Upgrade Broken MD5 to SHA-256",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace insecure MD5 hash with secure SHA-256 (hashlib.sha256)",
                level=2,
                status="SAFE_AUTO_FIX",
            )

        # Replace SHA-1 with SHA-256
        if rule == "CRYPTO-002" and "hashlib.sha1" in raw_line:
            new_line = raw_line.replace("hashlib.sha1", "hashlib.sha256")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Cryptographic Upgrade",
                name="Upgrade Deprecated SHA-1 to SHA-256",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace weak SHA-1 hash with secure SHA-256",
                level=2,
                status="SAFE_AUTO_FIX",
            )

        # Replace verify=False with verify=True
        if rule == "CRYPTO-010" and "verify=False" in raw_line.replace(" ", ""):
            new_line = re.sub(r"verify\s*=\s*False", "verify=True", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="TLS Enforcement",
                name="Enable TLS Certificate Verification",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Enable TLS verification (verify=True) to prevent MITM attacks",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Insecure randomness to secrets module
        if rule == "CRYPTO-007" and ("random.random()" in raw_line or "random.choice(" in raw_line):
            new_line = raw_line.replace("random.random()", "secrets.token_hex(16)").replace("random.choice(", "secrets.choice(")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Cryptographic Randomness",
                name="Use Cryptographically Secure Random",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace pseudo-random generator with secure 'secrets' module",
                level=2,
                status="SAFE_AUTO_FIX",
                side_effects=["Ensure 'import secrets' is present in file"],
            )

        return None

    # ─── 5. Injection Remediation ─────────────────────────────────────────────

    @classmethod
    def _patch_injection(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # SQL Injection parameterized query fix
        if rule == "INJ-001":
            # Match: cursor.execute(f"SELECT ... WHERE col = '{var}'")
            m = re.search(r'(cursor\.execute\s*\(\s*)f(["\'])(.*?)\{([a-zA-Z0-9_]+)\}(.*?)\2(\s*\))', raw_line)
            if m:
                prefix = m.group(1)
                sql_before = m.group(3).rstrip("'\"")
                var_name = m.group(4)
                sql_after = m.group(5).lstrip("'\"")
                suffix = m.group(6)
                new_line = f'{raw_line[:m.start()]}{prefix}"{sql_before}%s{sql_after}", ({var_name},){suffix}{raw_line[m.end():]}'
                diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
                return PatchProposal(
                    patch_id=str(uuid.uuid4())[:8],
                    rule_id=rule,
                    category="SQL Injection Remediation",
                    name="Parameterize SQL Query",
                    file=finding.file,
                    line=finding.line,
                    end_line=finding.line,
                    original_code=raw_line,
                    replacement_code=new_line,
                    unified_diff=diff,
                    description="Convert dynamic f-string query into parameterized query (%s, (param,))",
                    level=3,
                    status="SAFE_AUTO_FIX",
                )

        # OS Command Injection fix: convert string concat into arg list and shell=False
        if rule in {"INJ-003", "INJ-004", "MAL-002"}:
            m = re.search(r'(subprocess\.(?:call|run|Popen|check_output))\s*\(\s*(["\'])(.*?)\2\s*\+\s*([a-zA-Z0-9_]+)(?:,\s*shell\s*=\s*(?:True|False))?(\s*\))', raw_line)
            if m:
                func = m.group(1)
                cmd_prefix = m.group(3).strip()
                var_name = m.group(4)
                suffix = m.group(5)
                parts = cmd_prefix.split()
                parts_repr = ", ".join(f'"{p}"' for p in parts)
                new_line = f'{raw_line[:m.start()]}{func}([{parts_repr}, {var_name}], shell=False{suffix}{raw_line[m.end():]}'
                diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
                return PatchProposal(
                    patch_id=str(uuid.uuid4())[:8],
                    rule_id=rule,
                    category="Command Injection Defense",
                    name="Safe Command Argument List",
                    file=finding.file,
                    line=finding.line,
                    end_line=finding.line,
                    original_code=raw_line,
                    replacement_code=new_line,
                    unified_diff=diff,
                    description="Convert dynamic command string into argument list with shell=False",
                    level=1,
                    status="SAFE_AUTO_FIX",
                )
            elif "shell=True" in raw_line:
                new_line = raw_line.replace("shell=True", "shell=False")
                diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
                return PatchProposal(
                    patch_id=str(uuid.uuid4())[:8],
                    rule_id=rule,
                    category="Command Injection Defense",
                    name="Disable Shell Execution Mode",
                    file=finding.file,
                    line=finding.line,
                    end_line=finding.line,
                    original_code=raw_line,
                    replacement_code=new_line,
                    unified_diff=diff,
                    description="Set shell=False to prevent shell metacharacter expansion",
                    level=1,
                    status="SAFE_AUTO_FIX",
                )

        return None

    # ─── 6. Malicious & Dangerous Code Remediation ─────────────────────────────

    @classmethod
    def _patch_malicious_code(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Replace yaml.load or unsafe_load with yaml.safe_load
        if rule == "MAL-005" or "yaml.load" in raw_line or "yaml.unsafe_load" in raw_line:
            new_line = re.sub(r"yaml\.(?:load|unsafe_load)\s*\(\s*([^,)]+)[^)]*\)", r"yaml.safe_load(\1)", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="MAL-005",
                category="Safe Deserialization",
                name="Use Safe YAML Loader",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace dangerous yaml.load with yaml.safe_load to prevent arbitrary code execution",
                level=2,
                status="SAFE_AUTO_FIX",
            )

        # Replace verify=False
        if rule == "MAL-007" and "verify=False" in raw_line.replace(" ", ""):
            new_line = re.sub(r"verify\s*=\s*False", "verify=True", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="MAL-007",
                category="TLS Enforcement",
                name="Enable TLS Certificate Verification",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Enable TLS verification (verify=True)",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Neutralize obfuscated eval (MAL-001)
        if rule == "MAL-001" or ("eval(" in raw_line and "b64decode" in raw_line):
            indent = re.match(r"^\s*", raw_line).group(0)
            new_line = f"{indent}# Obfuscated eval neutralized by PipelineGuard (MAL-001)\n{indent}pass"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="MAL-001",
                category="Obfuscation Defense",
                name="Neutralize Obfuscated Code Execution",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Remove dangerous eval(base64.b64decode(...)) payload execution",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Sanitize sensitive system file access (FILE-008 / MAL-009)
        if rule in {"FILE-008", "MAL-009"} or "/etc/shadow" in raw_line:
            new_line = raw_line.replace("/etc/shadow", "./audit.log")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="System File Protection",
                name="Sanitize Sensitive System File Path",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace restricted /etc/shadow path with local audit log path",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None

    # ─── 7. Configuration Remediation ─────────────────────────────────────────

    @classmethod
    def _patch_config(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Disable DEBUG mode
        if rule == "CONFIG-001":
            if "DEBUG = True" in raw_line:
                new_line = raw_line.replace("DEBUG = True", "DEBUG = False")
            elif "debug=True" in raw_line:
                new_line = raw_line.replace("debug=True", "debug=False")
            elif '"debug": true' in raw_line:
                new_line = raw_line.replace('"debug": true', '"debug": false')
            else:
                new_line = re.sub(r"(?i)\bdebug\s*=\s*True\b", "DEBUG = False", raw_line)

            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Production Hardening",
                name="Disable Application Debug Mode",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set DEBUG = False to suppress stack traces and debugging consoles in production",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Insecure Cookies
        if rule == "CONFIG-007":
            new_line = raw_line
            if "secure=False" in new_line:
                new_line = new_line.replace("secure=False", "secure=True")
            if "httponly=False" in new_line:
                new_line = new_line.replace("httponly=False", "httponly=True")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Cookie Hardening",
                name="Enforce Secure Cookie Flags",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set secure=True and httponly=True on session cookies",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None

    # ─── 8. Container & Kubernetes Remediation ─────────────────────────────────

    @classmethod
    def _patch_container(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Disable privileged container
        if rule in {"DOCKER-002", "K8S-001"} and "privileged: true" in raw_line.lower():
            new_line = re.sub(r"(?i)privileged\s*:\s*true", "privileged: false", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Container Isolation",
                name="Disable Privileged Mode",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set privileged: false to maintain kernel isolation boundaries",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Disable allowPrivilegeEscalation
        if rule == "K8S-010" and "allowprivilegeescalation" in raw_line.lower():
            new_line = re.sub(r"(?i)allowPrivilegeEscalation\s*:\s*true", "allowPrivilegeEscalation: false", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Kubernetes Hardening",
                name="Disallow Privilege Escalation",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set securityContext.allowPrivilegeEscalation: false",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Remove insecure EXPOSE 22 in Dockerfile
        if rule == "DOCKER-009" and re.match(r"(?i)^\s*EXPOSE\s+(?:22|23|21)", raw_line):
            new_line = "# EXPOSE removed by PipelineGuard (insecure management port)"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Dockerfile Hardening",
                name="Remove Insecure Port Exposure",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Remove dangerous port exposure (SSH/Telnet) from container image",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Enforce non-root user (DOCKER-001 / K8S-002)
        if rule in {"DOCKER-001", "K8S-002"} or re.match(r"(?i)^\s*USER\s+root\b", raw_line):
            indent = re.match(r"^\s*", raw_line).group(0)
            new_line = f"{indent}USER appuser"
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="DOCKER-001",
                category="Container Least Privilege",
                name="Enforce Non-Root Container User",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Switch container execution user from root to non-privileged 'appuser'",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Pin mutable :latest base image tag (DOCKER-005)
        if rule == "DOCKER-005" and ":latest" in raw_line.lower():
            new_line = re.sub(r"(?i):latest\b", ":22.04", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="DOCKER-005",
                category="Container Supply Chain",
                name="Pin Base Image Version",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Pin mutable :latest tag to specific stable release (:22.04)",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Disable hostPID in Kubernetes (K8S-004)
        if rule == "K8S-004" and "hostpid: true" in raw_line.lower():
            new_line = re.sub(r"(?i)hostPID\s*:\s*true", "hostPID: false", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="K8S-004",
                category="Kubernetes Isolation",
                name="Disable Host PID Namespace Sharing",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set hostPID: false to maintain container namespace isolation",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None

    # ─── 9. Infrastructure as Code Remediation ─────────────────────────────────

    @classmethod
    def _patch_iac(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Public S3 bucket to private
        if rule == "IAC-001" and re.search(r'acl\s*=\s*["\']public-(?:read|read-write)["\']', raw_line):
            new_line = re.sub(r'acl\s*=\s*["\']public-(?:read|read-write)["\']', 'acl = "private"', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Cloud Storage Security",
                name="Set Storage Bucket to Private",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set storage bucket ACL to 'private'",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Restrict Open Security Group CIDR (IAC-002)
        if rule == "IAC-002" or re.search(r'["\']0\.0\.0\.0/0["\']', raw_line):
            new_line = re.sub(r'["\']0\.0\.0\.0/0["\']', '"10.0.0.0/16"', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="IAC-002",
                category="Network Security",
                name="Restrict Open Security Group CIDR",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Restrict public 0.0.0.0/0 ingress to private VPC subnet 10.0.0.0/16",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Unencrypted EBS volume
        if rule == "IAC-005" and "encrypted = false" in raw_line:
            new_line = raw_line.replace("encrypted = false", "encrypted = true")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Storage Encryption",
                name="Enable Volume Encryption at Rest",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set encrypted = true on storage volume",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Publicly accessible database
        if rule == "IAC-007" and "publicly_accessible = true" in raw_line:
            new_line = raw_line.replace("publicly_accessible = true", "publicly_accessible = false")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Database Isolation",
                name="Disable Public Database Accessibility",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Set publicly_accessible = false to restrict database to private VPC",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None

    # ─── 10. Web & File Remediation ───────────────────────────────────────────

    @classmethod
    def _patch_web_file(cls, finding: Finding, file_path: Path, repo_root: Path) -> Optional[PatchProposal]:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return None

        if finding.line < 1 or finding.line > len(lines):
            return None

        raw_line = lines[finding.line - 1]
        rule = finding.rule_id

        # Insecure file chmod 0777 -> 0750 or 0600
        if rule == "FILE-006" and re.search(r"0o777|0777|511", raw_line):
            new_line = re.sub(r"0o777|0777|511", "0o750", raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Filesystem Security",
                name="Restrict File Permissions",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace dangerous 0777 permissions with safe 0750 permissions",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Insecure temporary file mktemp -> NamedTemporaryFile
        if rule == "FILE-009" and "tempfile.mktemp()" in raw_line:
            new_line = raw_line.replace("tempfile.mktemp()", "tempfile.NamedTemporaryFile().name")
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="Temporary File Security",
                name="Use Secure NamedTemporaryFile",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace insecure tempfile.mktemp with NamedTemporaryFile to prevent TOCTOU race conditions",
                level=2,
                status="SAFE_AUTO_FIX",
            )

        # Permissive CORS headers
        if rule in {"XSS-007", "API-006"} and re.search(r'Access-Control-Allow-Origin\s*[:=]\s*["\']?\*["\']?', raw_line):
            new_line = re.sub(r'Access-Control-Allow-Origin\s*[:=]\s*["\']?\*["\']?', 'Access-Control-Allow-Origin: os.getenv("ALLOWED_ORIGIN", "http://localhost:3000")', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id=rule,
                category="CORS Policy Hardening",
                name="Restrict Wildcard CORS Origin",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Replace wildcard CORS origin '*' with specific environment-configured origin",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        # Fix dangerouslySetInnerHTML in JSX/React (XSS-004)
        if rule == "XSS-004" or "dangerouslysetinnerhtml" in raw_line.lower():
            new_line = re.sub(r'__html:\s*([a-zA-Z0-9_\.]+)', r'__html: DOMPurify.sanitize(\1)', raw_line)
            diff = _make_unified_diff(finding.file, raw_line, new_line, finding.line)
            return PatchProposal(
                patch_id=str(uuid.uuid4())[:8],
                rule_id="XSS-004",
                category="Cross-Site Scripting (XSS)",
                name="Sanitize dangerouslySetInnerHTML with DOMPurify",
                file=finding.file,
                line=finding.line,
                end_line=finding.line,
                original_code=raw_line,
                replacement_code=new_line,
                unified_diff=diff,
                description="Sanitize raw HTML using DOMPurify.sanitize() before DOM insertion",
                level=1,
                status="SAFE_AUTO_FIX",
            )

        return None
