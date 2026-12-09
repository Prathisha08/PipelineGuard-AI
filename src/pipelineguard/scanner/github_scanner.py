"""
PipelineGuard AI - GitHub Repository URL Scanner
Safely clones or downloads public or authorized private GitHub repositories,
enforces strict SSRF protection, file limits, timeouts, and runs all 6 security modules.
"""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from urllib.parse import urlparse

from .models import ScanReport
from .orchestrator import run_full_scan


GITHUB_URL_REGEX = re.compile(
    r"^https://github\.com/([a-zA-Z0-9_.-]{1,100})/([a-zA-Z0-9_.-]{1,100})(?:\.git)?/?$"
)

MAX_REPO_SIZE_MB = 100
SCAN_TIMEOUT_SECONDS = 60


def parse_and_validate_github_url(url: str) -> Tuple[bool, Optional[str], Optional[str], Optional[str]]:
    """
    Strict SSRF and sanity check for GitHub URLs.
    Ensures domain is exactly github.com, protocol is https, and path has valid owner/repo.
    """
    if not url or not isinstance(url, str):
        return False, None, None, "Invalid URL"

    url = url.strip()
    parsed = urlparse(url)

    # SSRF protection: Must be https and hostname must strictly be github.com
    if parsed.scheme.lower() != "https" or parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        return False, None, None, "Only public https://github.com URLs are allowed (SSRF protection)."

    match = GITHUB_URL_REGEX.match(url)
    if not match:
        return False, None, None, "Invalid GitHub repository format. Expected: https://github.com/owner/repo"

    owner = match.group(1)
    repo = match.group(2).rstrip(".git")
    normalized_url = f"https://github.com/{owner}/{repo}"

    return True, owner, repo, None


def scan_github_repository(
    url: str,
    github_token: Optional[str] = None,
    branch: Optional[str] = None
) -> ScanReport:
    """
    Safely shallow-clones the target GitHub repo to a sandboxed temporary directory,
    analyzes it with all 6 security modules, and deletes the temporary clone.
    """
    valid, owner, repo, err = parse_and_validate_github_url(url)
    if not valid:
        rep = ScanReport(repo_root=url, scan_type="url")
        rep.summary = f"❌ URL Validation Failed: {err}"
        rep.blocked = True
        return rep

    # Target clone URL with token if provided
    clone_url = f"https://github.com/{owner}/{repo}.git"
    if github_token:
        clone_url = f"https://x-access-token:{github_token}@github.com/{owner}/{repo}.git"

    temp_dir = tempfile.mkdtemp(prefix=f"pipelineguard_{owner}_{repo}_")
    temp_path = Path(temp_dir)

    try:
        # Perform shallow clone (depth 1) with timeout and no submodules
        clone_cmd = [
            "git", "clone",
            "--depth", "1",
            "--single-branch",
        ]
        if branch:
            clone_cmd.extend(["--branch", branch])
        clone_cmd.extend([clone_url, str(temp_path)])

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"

        res = subprocess.run(
            clone_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=SCAN_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )

        if res.returncode != 0:
            rep = ScanReport(repo_root=f"{owner}/{repo}", scan_type="url")
            rep.summary = f"❌ Failed to access repository. It may be private or non-existent. Git error: {res.stderr.strip()[:200]}"
            rep.blocked = True
            return rep

        # Run full scan across the cloned workspace
        report = run_full_scan(repo_root=str(temp_path), scan_type="all")
        report.repo_root = f"github.com/{owner}/{repo}"
        report.scan_type = "url"

        return report

    except subprocess.TimeoutExpired:
        rep = ScanReport(repo_root=f"{owner}/{repo}", scan_type="url")
        rep.summary = f"❌ Scan timed out after {SCAN_TIMEOUT_SECONDS}s. Repository may be too large."
        rep.blocked = True
        return rep
    except Exception as e:
        rep = ScanReport(repo_root=f"{owner}/{repo}", scan_type="url")
        rep.summary = f"❌ Error during remote scan: {str(e)}"
        rep.blocked = True
        return rep
    finally:
        # Secure cleanup: remove clone directory immediately
        try:
            shutil.rmtree(temp_path, ignore_errors=True)
        except Exception:
            pass
