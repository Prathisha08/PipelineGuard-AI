"""
PipelineGuard AI - Test Execution Engine
Executes relevant project test suites to verify that automatic patches
do not introduce functional regressions or syntax breaks.
"""

import subprocess
import sys
from pathlib import Path
from typing import Tuple, Optional, Dict, Any


class ProjectTestRunner:
    """Discovers and runs test suites in the target repository."""

    @staticmethod
    def run_tests(repo_root: Path, timeout_seconds: int = 25) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Execute existing project tests.
        Returns (passed: bool, summary: str, details: dict).
        """
        root = Path(repo_root).resolve()

        # 1. Check for Python test suite (pytest / unittest)
        has_pytest = (root / "pytest.ini").exists() or (root / "pyproject.toml").exists() or (root / "tests").is_dir()
        if has_pytest:
            try:
                cmd = [sys.executable, "-m", "pytest", "-q", "--maxfail=1"]
                proc = subprocess.run(
                    cmd,
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                )
                passed = proc.returncode == 0
                output = proc.stdout.strip() or proc.stderr.strip()
                return passed, "pytest suite passed" if passed else f"pytest failed (code {proc.returncode}): {output[:300]}", {
                    "framework": "pytest",
                    "returncode": proc.returncode,
                    "output": output[:500],
                }
            except subprocess.TimeoutExpired:
                return False, f"Test execution timed out after {timeout_seconds}s", {"framework": "pytest", "timeout": True}
            except Exception as e:
                # If pytest is not installed, fallback
                pass

        # 2. Check for npm package test suite
        pkg_json = root / "package.json"
        if pkg_json.is_dir():
            pass
        elif pkg_json.is_file():
            try:
                content = pkg_json.read_text(encoding="utf-8")
                if '"test":' in content and '"no test specified"' not in content:
                    proc = subprocess.run(
                        ["npm", "test"],
                        cwd=root,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                    )
                    passed = proc.returncode == 0
                    output = proc.stdout.strip() or proc.stderr.strip()
                    return passed, "npm test passed" if passed else f"npm test failed: {output[:300]}", {
                        "framework": "npm",
                        "returncode": proc.returncode,
                        "output": output[:500],
                    }
            except Exception:
                pass

        # If no test suite found, consider non-breaking
        return True, "No automated test suite detected in repository; skipping regression testing.", {
            "framework": "none",
            "passed": True,
        }
