"""
PipelineGuard AI - Atomic Patcher & Rollback Engine
Applies validated patches to physical files on disk with transactional backup,
syntax verification, side-effect application, and automatic rollback on failure.
"""

import ast
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple, List, Dict
import yaml

from .models import PatchProposal


class AtomicPatcher:
    """Manages transactional application and rollback of code patches."""

    def __init__(self, repo_root: Path):
        self.repo_root = Path(repo_root).resolve()
        self.backup_dir = self.repo_root / ".pipelineguard" / "backups" / datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    def apply_patch(self, proposal: PatchProposal) -> Tuple[bool, Optional[str]]:
        """
        Safely apply patch proposal to the repository file.
        Returns (success: bool, error_message: Optional[str]).
        """
        target_file = self.repo_root / proposal.file
        if not target_file.exists() or not target_file.is_file():
            proposal.applied = False
            proposal.error = f"Target file '{proposal.file}' does not exist on disk."
            return False, proposal.error

        # 1. Create transactional backup
        try:
            rel_path = target_file.relative_to(self.repo_root)
            backup_file = self.backup_dir / rel_path
            backup_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target_file, backup_file)
        except Exception as e:
            proposal.applied = False
            proposal.error = f"Failed to create backup: {e}"
            return False, proposal.error

        # 2. Read and apply line replacement
        try:
            content = target_file.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()

            if proposal.line < 1 or proposal.line > len(lines):
                proposal.applied = False
                proposal.error = f"Line {proposal.line} out of range (1..{len(lines)})"
                return False, proposal.error

            lines[proposal.line - 1] = proposal.replacement_code
            new_content = "\n".join(lines) + ("\n" if content.endswith("\n") else "")

            # 3. Handle Python imports if required by side-effects
            if target_file.suffix.lower() in {".py", ".pyw"}:
                new_content = self._ensure_python_imports(new_content, proposal.side_effects)

            # 4. Syntax verification
            syntax_ok, syntax_err = self._verify_syntax(target_file, new_content)
            if not syntax_ok:
                # Rollback immediately!
                shutil.copy2(backup_file, target_file)
                proposal.applied = False
                proposal.rolled_back = True
                proposal.error = f"Syntax validation failed ({syntax_err}). Rolled back."
                return False, proposal.error

            # 5. Write modified content atomically
            temp_file = target_file.with_suffix(target_file.suffix + ".pg_tmp")
            temp_file.write_text(new_content, encoding="utf-8")
            temp_file.replace(target_file)

            # 6. Apply side-effects (.env, .gitignore, .env.example)
            self._apply_side_effects(proposal.side_effects)

            proposal.applied = True
            proposal.error = None
            return True, None

        except Exception as e:
            # Revert from backup if present
            try:
                if backup_file.exists():
                    shutil.copy2(backup_file, target_file)
            except Exception:
                pass
            proposal.applied = False
            proposal.rolled_back = True
            proposal.error = str(e)
            return False, str(e)

    def rollback_patch(self, proposal: PatchProposal) -> Tuple[bool, Optional[str]]:
        """Roll back an applied patch using the transactional backup."""
        target_file = self.repo_root / proposal.file
        rel_path = target_file.relative_to(self.repo_root)
        backup_file = self.backup_dir / rel_path

        if not backup_file.exists():
            return False, f"No backup found for {proposal.file}"

        try:
            shutil.copy2(backup_file, target_file)
            proposal.applied = False
            proposal.rolled_back = True
            return True, None
        except Exception as e:
            return False, f"Rollback failed: {e}"

    def _verify_syntax(self, file_path: Path, content: str) -> Tuple[bool, Optional[str]]:
        """Verify that modified file syntax is structurally valid before committing to disk."""
        suffix = file_path.suffix.lower()
        if suffix in {".py", ".pyw"}:
            try:
                ast.parse(content, filename=str(file_path))
                return True, None
            except SyntaxError as se:
                return False, f"Python SyntaxError: {se.msg} at line {se.lineno}"
        elif suffix == ".json":
            try:
                json.loads(content)
                return True, None
            except json.JSONDecodeError as je:
                return False, f"JSONDecodeError: {je.msg}"
        elif suffix in {".yml", ".yaml"}:
            try:
                yaml.safe_load(content)
                return True, None
            except yaml.YAMLError as ye:
                return False, f"YAMLError: {ye}"
        return True, None

    def _ensure_python_imports(self, content: str, side_effects: List[str]) -> str:
        """Inject required imports (e.g. os, secrets) at the top of Python files."""
        needed = []
        for se in side_effects:
            if "import os" in se:
                needed.append("import os")
            if "import secrets" in se:
                needed.append("import secrets")

        if not needed:
            return content

        lines = content.splitlines()
        existing = {line.strip() for line in lines}

        to_add = [imp for imp in needed if imp not in existing]
        if not to_add:
            return content

        insert_idx = 0
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("#!") or stripped.startswith("# -*-"):
                insert_idx = idx + 1
            elif stripped.startswith('"""') or stripped.startswith("'''"):
                pass
            else:
                break

        for imp in reversed(to_add):
            lines.insert(insert_idx, imp)

        return "\n".join(lines) + ("\n" if content.endswith("\n") else "")

    def _apply_side_effects(self, side_effects: List[str]):
        """Safely execute side effects (.env creation, .gitignore updates, .env.example)."""
        for se in side_effects:
            # 1. Save secret to .env
            if se.startswith("Save secret to .env:"):
                line_to_add = se.split("Save secret to .env:")[1].strip()
                env_file = self.repo_root / ".env"
                existing = env_file.read_text(encoding="utf-8", errors="replace") if env_file.exists() else ""
                if line_to_add not in existing:
                    with open(env_file, "a", encoding="utf-8") as f:
                        if existing and not existing.endswith("\n"):
                            f.write("\n")
                        f.write(f"{line_to_add}\n")

            # 2. Ensure .env in .gitignore
            elif "in .gitignore" in se:
                gi = self.repo_root / ".gitignore"
                gi_content = gi.read_text(encoding="utf-8", errors="replace") if gi.exists() else ""
                gi_lines = [l.strip() for l in gi_content.splitlines()]
                patterns_to_add = [".env"]
                if "pem" in se or "key" in se:
                    patterns_to_add.extend(["*.pem", "*.key"])
                for pat in patterns_to_add:
                    if pat not in gi_lines and f"/{pat}" not in gi_lines:
                        with open(gi, "a", encoding="utf-8") as f:
                            if gi_content and not gi_content.endswith("\n"):
                                f.write("\n")
                                gi_content += "\n"
                            f.write(f"{pat}\n")

            # 3. Add placeholder to .env.example
            elif se.startswith("Add placeholder to .env.example:"):
                placeholder_line = se.split("Add placeholder to .env.example:")[1].strip()
                example_file = self.repo_root / ".env.example"
                ex_content = example_file.read_text(encoding="utf-8", errors="replace") if example_file.exists() else ""
                if placeholder_line not in ex_content:
                    with open(example_file, "a", encoding="utf-8") as f:
                        if ex_content and not ex_content.endswith("\n"):
                            f.write("\n")
                        f.write(f"{placeholder_line}\n")
