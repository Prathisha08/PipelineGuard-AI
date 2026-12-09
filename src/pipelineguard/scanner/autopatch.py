"""
PipelineGuard AI - Automated Code Patching & Remediation Engine
Provides automated 1-click fixes for hardcoded secrets, vulnerable dependencies, and unsafe CI/CD workflows.
"""

import difflib
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import Finding, ScanReport


@dataclass
class PatchProposal:
    patch_id: str
    rule_id: str
    category: str
    file: str
    line: int
    original_line: str
    replacement_line: str
    unified_diff: str
    description: str
    side_effects: List[str] = field(default_factory=list)
    applied: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "patch_id": self.patch_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "original_line": self.original_line,
            "replacement_line": self.replacement_line,
            "unified_diff": self.unified_diff,
            "description": self.description,
            "side_effects": self.side_effects,
            "applied": self.applied,
            "error": self.error,
        }


def _make_diff(file_path: str, orig_line: str, new_line: str, line_no: int) -> str:
    """Generate a clean unified diff for a single line replacement."""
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


def propose_secret_patch(finding: Finding, repo_root: Path) -> Optional[PatchProposal]:
    """
    Generate patch for hardcoded secrets and passwords.
    Moves secret literal to local .env and replaces code with os.getenv('VAR', '').
    """
    file_path = repo_root / finding.file
    if not file_path.exists() or not file_path.is_file():
        return None

    norm_name = file_path.name.lower()
    if norm_name.startswith(".env") or norm_name.endswith((".example", ".sample")):
        return None

    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return None

    if finding.line < 1 or finding.line > len(lines):
        return None

    raw_line = lines[finding.line - 1]

    # Match variable assignment: VAR_NAME = "secret_value" or VAR_NAME: "secret_value"
    pattern = re.compile(
        r"^(\s*)([A-Za-z0-9_]+)\s*([:=])\s*([\'\"])([^\'\"]+)([\'\"])(\s*(?:#.*)?)$"
    )
    m = pattern.match(raw_line)
    if not m:
        # Fallback search anywhere in line
        loose_pattern = re.compile(r"([A-Za-z0-9_]+)\s*=\s*[\'\"]([^\'\"]+)[\'\"]")
        m2 = loose_pattern.search(raw_line)
        if not m2:
            return None
        var_name = m2.group(1)
        secret_val = m2.group(2)
        indent = re.match(r"^\s*", raw_line).group(0)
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

    diff = _make_diff(finding.file, raw_line, new_line, finding.line)
    side_effects = [
        f"Save secret to .env: {var_name}=\"{secret_val}\"",
        "Ensure .env is listed in .gitignore",
        f"Add placeholder to .env.example: {var_name}=\"\"",
    ]
    if is_python:
        side_effects.append(f"Ensure 'import os' is present in {finding.file}")

    return PatchProposal(
        patch_id=str(uuid.uuid4())[:8],
        rule_id=finding.rule_id,
        category="Secret Remediation",
        file=finding.file,
        line=finding.line,
        original_line=raw_line,
        replacement_line=new_line,
        unified_diff=diff,
        description=f"Extract hardcoded {var_name} to .env and load securely via environment variable",
        side_effects=side_effects,
    )


def propose_dependency_patch(finding: Finding, repo_root: Path) -> Optional[PatchProposal]:
    """Generate patch for vulnerable dependencies by bumping version."""
    if not finding.fixed_version:
        return None

    file_path = repo_root / finding.file
    if not file_path.exists() or not file_path.is_file():
        return None

    norm_name = file_path.name.lower()
    if norm_name.startswith(".env") or norm_name.endswith((".example", ".sample")):
        return None

    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return None

    if finding.line < 1 or finding.line > len(lines):
        return None

    raw_line = lines[finding.line - 1]
    pkg_name = finding.package_name
    if not pkg_name:
        # Infer package name from line e.g. requests==2.20.0
        m = re.match(r"^([a-zA-Z0-9_\-\.]+)", raw_line.strip())
        if m:
            pkg_name = m.group(1)

    if not pkg_name:
        return None

    # Replace version constraint
    if "requirements" in finding.file.lower():
        new_line = re.sub(
            r"^[a-zA-Z0-9_\-\.]+\s*(?:==|<=|<|>=|~=)\s*[a-zA-Z0-9_\-\.]+",
            f"{pkg_name}>={finding.fixed_version}",
            raw_line.strip(),
        )
    elif "package.json" in finding.file.lower():
        new_line = re.sub(
            r'("?' + re.escape(pkg_name) + r'"?\s*:\s*)"[^"]+"',
            r'\1"^' + finding.fixed_version + '"',
            raw_line,
        )
    else:
        new_line = f"{pkg_name}>={finding.fixed_version}"

    diff = _make_diff(finding.file, raw_line, new_line, finding.line)

    return PatchProposal(
        patch_id=str(uuid.uuid4())[:8],
        rule_id=finding.rule_id,
        category="Dependency Patch",
        file=finding.file,
        line=finding.line,
        original_line=raw_line,
        replacement_line=new_line,
        unified_diff=diff,
        description=f"Upgrade {pkg_name} to patched version >= {finding.fixed_version} (resolves {finding.cve or 'vulnerability'})",
        side_effects=[f"Run 'pip install {pkg_name}>={finding.fixed_version}' to update environment lockfile"],
    )


def propose_workflow_patch(finding: Finding, repo_root: Path) -> Optional[PatchProposal]:
    """Generate patch for CI/CD workflow security issues."""
    file_path = repo_root / finding.file
    if not file_path.exists() or not file_path.is_file():
        return None

    norm_name = file_path.name.lower()
    if norm_name.startswith(".env") or norm_name.endswith((".example", ".sample")):
        return None

    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return None

    if finding.line < 1 or finding.line > len(lines):
        return None

    raw_line = lines[finding.line - 1]

    # Fix permissions: write-all
    if "write-all" in raw_line:
        indent = re.match(r"^\s*", raw_line).group(0)
        new_line = f"{indent}permissions:\n{indent}  contents: read"
        diff = _make_diff(finding.file, raw_line, new_line, finding.line)
        return PatchProposal(
            patch_id=str(uuid.uuid4())[:8],
            rule_id=finding.rule_id,
            category="CI/CD Least Privilege",
            file=finding.file,
            line=finding.line,
            original_line=raw_line,
            replacement_line=new_line,
            unified_diff=diff,
            description="Replace excessive write-all permissions with minimal read-only scope",
            side_effects=["Ensure any build step requiring write (e.g. releases) explicitly declares its required token scope."],
        )

    # Fix unpinned actions (e.g. uses: actions/checkout@v2 -> v4.1.1)
    if "actions/checkout@" in raw_line and ("@v1" in raw_line or "@v2" in raw_line or "@v3" in raw_line):
        indent = re.match(r"^\s*", raw_line).group(0)
        new_line = f"{indent}uses: actions/checkout@b4ffde56f4b0f05e53b9d99b6f42f30771b65214 # v4.1.1 (pinned SHA)"
        diff = _make_diff(finding.file, raw_line, new_line, finding.line)
        return PatchProposal(
            patch_id=str(uuid.uuid4())[:8],
            rule_id=finding.rule_id,
            category="CI/CD Action Pinning",
            file=finding.file,
            line=finding.line,
            original_line=raw_line,
            replacement_line=new_line,
            unified_diff=diff,
            description="Pin actions/checkout to immutable commit SHA to prevent supply-chain tag hijacking",
            side_effects=[],
        )

    return None


def generate_patches_for_report(report: ScanReport, repo_root: str) -> List[PatchProposal]:
    """Scan all findings in report and generate auto-patch proposals."""
    root = Path(repo_root).resolve()
    proposals: List[PatchProposal] = []

    for finding in report.findings:
        if finding.suppressed:
            continue

        p: Optional[PatchProposal] = None
        if finding.module == "secrets" or "SEC-" in finding.rule_id:
            p = propose_secret_patch(finding, root)
        elif finding.module == "dependencies" or "DEP-" in finding.rule_id:
            p = propose_dependency_patch(finding, root)
        elif finding.module == "cicd" or "CICD-" in finding.rule_id:
            p = propose_workflow_patch(finding, root)

        if p:
            proposals.append(p)
        else:
            try:
                from ..remediation.registry import RemediationRegistry
                p_new = RemediationRegistry.generate_patch(finding, root)
                if p_new:
                    proposals.append(PatchProposal(
                        patch_id=p_new.patch_id,
                        rule_id=p_new.rule_id,
                        category=p_new.category,
                        file=p_new.file,
                        line=p_new.line,
                        original_line=p_new.original_code,
                        replacement_line=p_new.replacement_code,
                        unified_diff=p_new.unified_diff,
                        description=p_new.description,
                        side_effects=p_new.side_effects,
                    ))
            except Exception:
                pass

    return proposals


def apply_patch(proposal: PatchProposal, repo_root: str) -> Tuple[bool, Optional[str]]:
    """
    Safely apply a patch proposal to the repository files on disk,
    including any side-effects like updating .env, .gitignore, and imports.
    """
    root = Path(repo_root).resolve()
    target_file = root / proposal.file

    if not target_file.exists():
        return False, f"Target file '{proposal.file}' does not exist on disk."

    try:
        content = target_file.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()

        if proposal.line < 1 or proposal.line > len(lines):
            return False, f"Line {proposal.line} out of bounds in '{proposal.file}'"

        # Check that original line still matches
        curr_line = lines[proposal.line - 1]
        if curr_line.strip() != proposal.original_line.strip():
            # If line shifted, attempt fuzzy line match nearby (+/- 5 lines)
            matched_idx = -1
            for delta in range(-5, 6):
                test_idx = proposal.line - 1 + delta
                if 0 <= test_idx < len(lines) and lines[test_idx].strip() == proposal.original_line.strip():
                    matched_idx = test_idx
                    break
            if matched_idx == -1:
                return False, f"Line {proposal.line} content changed since scan. Aborting patch for safety."
            target_idx = matched_idx
        else:
            target_idx = proposal.line - 1

        # Replace line(s)
        rep_lines = proposal.replacement_line.splitlines()
        lines[target_idx : target_idx + 1] = rep_lines

        # Check if Python file needs `import os`
        if target_file.suffix.lower() in {".py", ".pyw"} and "os." in proposal.replacement_line:
            has_import_os = any(
                re.match(r"^\s*(import\s+os|from\s+os\s+import)", ln) for ln in lines
            )
            if not has_import_os:
                # Add `import os` after docstring or at line 1
                insert_pos = 0
                for idx, ln in enumerate(lines[:15]):
                    if ln.startswith('"""') or ln.startswith("'''"):
                        # Skip docstring
                        for end_idx in range(idx + 1, min(idx + 30, len(lines))):
                            if '"""' in lines[end_idx] or "'''" in lines[end_idx]:
                                insert_pos = end_idx + 1
                                break
                        break
                    elif ln.startswith("#"):
                        insert_pos = idx + 1
                lines.insert(insert_pos, "import os")

        target_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # Execute side-effects
        # 1. Update .env
        env_file = root / ".env"
        env_example = root / ".env.example"
        gitignore_file = root / ".gitignore"

        for effect in proposal.side_effects:
            if effect.startswith("Save secret to .env: "):
                secret_entry = effect[len("Save secret to .env: ") :].strip()
                var_key = secret_entry.split("=")[0].strip()
                # Append or update in .env
                existing_env = env_file.read_text(encoding="utf-8", errors="replace") if env_file.exists() else ""
                if var_key not in existing_env:
                    with open(env_file, "a", encoding="utf-8") as f:
                        if existing_env and not existing_env.endswith("\n"):
                            f.write("\n")
                        f.write(f"{secret_entry}\n")

                # Also update .env.example
                existing_ex = env_example.read_text(encoding="utf-8", errors="replace") if env_example.exists() else ""
                if var_key not in existing_ex:
                    with open(env_example, "a", encoding="utf-8") as f:
                        if existing_ex and not existing_ex.endswith("\n"):
                            f.write("\n")
                        f.write(f'{var_key}=""\n')

            if "Ensure .env is listed in .gitignore" in effect:
                existing_gi = gitignore_file.read_text(encoding="utf-8", errors="replace") if gitignore_file.exists() else ""
                if ".env" not in [line.strip() for line in existing_gi.splitlines()]:
                    with open(gitignore_file, "a", encoding="utf-8") as f:
                        if existing_gi and not existing_gi.endswith("\n"):
                            f.write("\n")
                        f.write(".env\n")

        proposal.applied = True
        return True, None

    except Exception as e:
        proposal.error = str(e)
        return False, str(e)


def format_patch_display(proposals: List[PatchProposal], color: bool = True) -> str:
    """Format patch proposals into a clear terminal preview with unified diff."""
    if not proposals:
        return "ℹ️  No auto-patchable security findings detected."

    RED = "\033[91m" if color else ""
    GREEN = "\033[92m" if color else ""
    CYAN = "\033[96m" if color else ""
    YELLOW = "\033[93m" if color else ""
    BOLD = "\033[1m" if color else ""
    RESET = "\033[0m" if color else ""

    lines = [
        f"\n{BOLD}{CYAN}⚡ PIPELINEGUARD AI — AUTO-PATCH REMEDIATION ENGINE{RESET}",
        f"{CYAN}   Found {len(proposals)} fixable security vulnerabilities.{RESET}\n",
        "────────────────────────────────────────────────────────────",
    ]

    for idx, p in enumerate(proposals, 1):
        lines.append(f"{BOLD}[{idx}/{len(proposals)}] {p.category} ({p.rule_id}){RESET}")
        lines.append(f"   Target : {BOLD}{p.file}:{p.line}{RESET}")
        lines.append(f"   Fix    : {p.description}")

        if p.side_effects:
            lines.append(f"   Side Effects:")
            for eff in p.side_effects:
                lines.append(f"     {YELLOW}•{RESET} {eff}")

        lines.append(f"\n   {BOLD}Proposed Diff:{RESET}")
        for diff_line in p.unified_diff.splitlines():
            if diff_line.startswith("+") and not diff_line.startswith("+++"):
                lines.append(f"     {GREEN}{diff_line}{RESET}")
            elif diff_line.startswith("-") and not diff_line.startswith("---"):
                lines.append(f"     {RED}{diff_line}{RESET}")
            else:
                lines.append(f"     {diff_line}")
        lines.append("\n────────────────────────────────────────────────────────────")

    return "\n".join(lines)
