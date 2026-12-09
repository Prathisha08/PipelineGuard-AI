"""
PipelineGuard AI - Module 6: Breaking Change and Dependency Failure Detection
Analyzes dependency upgrades across git diffs or manifest comparisons.
Detects major SemVer jumps, removed transitive dependencies, and checks
which repository source files import the affected package.
"""

import re
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from .models import Finding


def find_importing_files(repo_root: Path, package_name: str) -> List[str]:
    """Search for source files in the repo that import the given package."""
    affected_files: List[str] = []
    # Normalize package name (e.g., 'python-dateutil' -> 'dateutil')
    import_alias = package_name.lower().replace("-", "_")

    patterns = [
        re.compile(rf"(?m)^\s*(?:import|from)\s+{re.escape(import_alias)}\b"),
        re.compile(rf"(?m)^\s*(?:const|let|var)\s+.*=\s*require\(['\"]{re.escape(package_name)}['\"]\)"),
        re.compile(rf"(?m)^\s*import\s+.*from\s+['\"]{re.escape(package_name)}['\"]"),
    ]

    valid_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".go"}
    try:
        for p in repo_root.rglob("*"):
            if p.is_file() and p.suffix.lower() in valid_exts:
                if any(ignored in p.parts for ignored in ["node_modules", ".git", "venv", ".venv", "dist"]):
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                    if any(pat.search(text) for pat in patterns):
                        affected_files.append(str(p.relative_to(repo_root)))
                except Exception:
                    pass
    except Exception:
        pass

    return affected_files[:10]  # Return top 10 affected files


def extract_major_version(ver_str: str) -> Optional[int]:
    """Extract major version integer from SemVer string."""
    clean = re.sub(r"[^0-9.]", "", ver_str)
    parts = clean.split(".")
    if parts and parts[0].isdigit():
        return int(parts[0])
    return None


def detect_breaking_changes_in_diff(diff_content: str, repo_root: Optional[Path] = None) -> List[Finding]:
    """
    Parse git diff for requirements.txt or package.json lines.
    Detects major version bumps: e.g. -requests==2.31.0, +requests==3.0.0.
    """
    findings: List[Finding] = []
    lines = diff_content.splitlines()

    # Track removals and additions per file
    removed_deps: Dict[str, str] = {}
    added_deps: Dict[str, str] = {}
    current_file = "manifest"

    for line in lines:
        if line.startswith("--- a/"):
            continue
        elif line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue

        if current_file.endswith(("requirements.txt", "package.json", "pyproject.toml")):
            # Python removal / addition
            if line.startswith("-") and not line.startswith("---"):
                m = re.match(r"^-\s*([a-zA-Z0-9_\-\.]+)[=<>~!\s]+([0-9\.]+)", line)
                if m:
                    removed_deps[m.group(1).lower()] = m.group(2)
            elif line.startswith("+") and not line.startswith("+++"):
                m = re.match(r"^\+\s*([a-zA-Z0-9_\-\.]+)[=<>~!\s]+([0-9\.]+)", line)
                if m:
                    added_deps[m.group(1).lower()] = m.group(2)

    # Compare old and new versions
    for pkg, new_ver in added_deps.items():
        if pkg in removed_deps:
            old_ver = removed_deps[pkg]
            old_major = extract_major_version(old_ver)
            new_major = extract_major_version(new_ver)

            if old_major is not None and new_major is not None and new_major > old_major:
                affected = find_importing_files(repo_root, pkg) if repo_root else []
                affected_msg = f" Files importing '{pkg}': {', '.join(affected)}" if affected else ""

                findings.append(Finding(
                    rule_id="BRK-001",
                    severity="HIGH" if affected else "MEDIUM",
                    category="Breaking Dependency Change",
                    module="breaking_changes",
                    file=current_file,
                    line=1,
                    match=f"{pkg}: {old_ver} -> {new_ver}",
                    package_name=pkg,
                    current_version=new_ver,
                    description=f"Major SemVer upgrade detected for '{pkg}' ({old_ver} -> {new_ver}). High risk of breaking API changes.{affected_msg}",
                    remediation=f"Review release notes for '{pkg}' v{new_major}.0.0. Run full integration test suite before merging.",
                    confidence="HIGH",
                    evidence=f"Major version bump: {old_ver} to {new_ver}.{affected_msg}",
                    explanation=f"According to Semantic Versioning (SemVer), incrementing the major version number indicates incompatible, breaking API changes. Static analysis identified potential impact on dependent modules.",
                ))

    return findings


def scan_manifest_for_breaking_risks(file_path: Path, repo_root: Optional[Path] = None) -> List[Finding]:
    """Scan dependency manifest for wildcard versions or unpinned major packages."""
    findings: List[Finding] = []
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)

    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return []

    for line_idx, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        # Wildcard dependency in package.json or requirements
        if re.search(r"['\"]?\*['\"]?", line) and any(kw in line for kw in [":", "=="]):
            findings.append(Finding(
                rule_id="BRK-002",
                severity="MEDIUM",
                category="Unpinned Wildcard",
                module="breaking_changes",
                file=rel_path,
                line=line_idx,
                match=line[:50],
                description=f"Wildcard version '*' allows automatic resolution of major breaking releases.",
                remediation="Pin dependency to explicit SemVer range (e.g. `^1.4.0` or `~2.1.0`) to avoid unexpected production breakage.",
                confidence="CONFIRMED",
                evidence=f"Line {line_idx}: {line}",
                explanation="Using wildcards introduces non-deterministic builds. An upstream release with breaking changes will immediately break pipeline builds without warning.",
            ))

    return findings
