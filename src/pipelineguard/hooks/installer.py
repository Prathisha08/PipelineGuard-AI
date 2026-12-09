"""
PipelineGuard AI - Git Hook Installer & Uninstaller
Safely installs, chains, or uninstalls pre-commit hooks across Windows, Linux, and macOS.
"""

import os
import sys
from pathlib import Path


HOOK_MARKER = "# PipelineGuard AI - Pre-commit Hook"


def get_git_hooks_dir(repo_path: Path) -> Path:
    """Find the .git/hooks directory."""
    git_dir = repo_path / ".git"
    if not git_dir.exists():
        raise FileNotFoundError(f"Not a git repository: {repo_path} (no .git directory found)")
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    return hooks_dir


def install_pre_commit_hook(repo_path: Path) -> str:
    """
    Install cross-platform pre-commit hook into repo_path/.git/hooks/pre-commit.
    Preserves and chains existing pre-commit hooks safely.
    """
    hooks_dir = get_git_hooks_dir(repo_path)
    hook_file = hooks_dir / "pre-commit"
    legacy_hook_file = hooks_dir / "pre-commit.legacy"

    # If hook already installed by us, report success
    if hook_file.exists():
        existing_content = hook_file.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER in existing_content:
            return f"PipelineGuard pre-commit hook is already installed at {hook_file}"

        # If a non-PipelineGuard hook exists, preserve it as legacy hook
        print(f"ℹ️  Existing pre-commit hook found. Backing up to {legacy_hook_file.name} to preserve chaining.")
        legacy_hook_file.write_text(existing_content, encoding="utf-8")
        if sys.platform != "win32":
            try:
                os.chmod(legacy_hook_file, 0o755)
            except Exception:
                pass

    py_exec_posix = sys.executable.replace("\\", "/")

    # Cross-platform posix shell script compatible with Git Bash / Windows / Linux / macOS
    hook_script = f"""#!/bin/sh
{HOOK_MARKER}
# Secure Every Commit. Protect Every Pipeline.

export PYTHONIOENCODING=utf-8
export PYTHONUNBUFFERED=1

# Locate python binary (prioritize current environment executable)
if [ -f "{py_exec_posix}" ]; then
    PY_BIN="{py_exec_posix}"
elif command -v py >/dev/null 2>&1; then
    PY_BIN="py -3"
elif command -v python3 >/dev/null 2>&1; then
    PY_BIN=python3
elif command -v python >/dev/null 2>&1; then
    PY_BIN=python
else
    echo "❌ PipelineGuard: Python 3 not found."
    exit 1
fi

# Run PipelineGuard pre-commit scanner
"$PY_BIN" -m pipelineguard.hooks.pre_commit
STATUS=$?

if [ $STATUS -ne 0 ]; then
    echo "⛔ Commit aborted by PipelineGuard AI."
    exit $STATUS
fi

# If a preserved legacy hook exists, chain and execute it
if [ -f "$(dirname "$0")/pre-commit.legacy" ]; then
    sh "$(dirname "$0")/pre-commit.legacy" "$@"
    exit $?
fi

exit 0
"""

    hook_file.write_text(hook_script, encoding="utf-8")

    # Make executable on Unix
    if sys.platform != "win32":
        try:
            os.chmod(hook_file, 0o755)
        except Exception:
            pass

    return f"✅ PipelineGuard pre-commit hook successfully installed at: {hook_file}"


def uninstall_pre_commit_hook(repo_path: Path) -> str:
    """
    Remove PipelineGuard pre-commit hook and restore any legacy hook.
    """
    hooks_dir = get_git_hooks_dir(repo_path)
    hook_file = hooks_dir / "pre-commit"
    legacy_hook_file = hooks_dir / "pre-commit.legacy"

    if not hook_file.exists():
        return "No pre-commit hook found in this repository."

    content = hook_file.read_text(encoding="utf-8", errors="ignore")
    if HOOK_MARKER not in content:
        return "The existing pre-commit hook was not created by PipelineGuard AI. Leaving untouched."

    hook_file.unlink()

    # Restore legacy hook if it exists
    if legacy_hook_file.exists():
        legacy_content = legacy_hook_file.read_text(encoding="utf-8")
        hook_file.write_text(legacy_content, encoding="utf-8")
        legacy_hook_file.unlink()
        if sys.platform != "win32":
            try:
                os.chmod(hook_file, 0o755)
            except Exception:
                pass
        return f"✅ PipelineGuard hook removed. Restored original pre-commit hook."

    return f"✅ PipelineGuard pre-commit hook successfully uninstalled."
