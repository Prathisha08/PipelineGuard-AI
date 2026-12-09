"""
PipelineGuard AI - Web Terminal Execution Endpoint
Provides safe, interactive terminal command execution for the SaaS dashboard.
"""

import os
import subprocess
import time
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel

from ..database import get_db
from ..models import User
from ..auth import get_current_user_optional


router = APIRouter(prefix="/api/terminal", tags=["terminal"])


class TerminalExecRequest(BaseModel):
    command: str
    repo_path: Optional[str] = None


ALLOWED_PREFIXES = (
    "pipelineguard",
    "git status",
    "git diff",
    "git log",
    "git branch",
)


@router.post("/exec")
def execute_terminal_command(
    req: TerminalExecRequest,
    user: Optional[User] = Depends(get_current_user_optional),
):
    """
    Executes a PipelineGuard CLI or safe Git command and returns colorized terminal output.
    """
    cmd_str = req.command.strip()
    if not cmd_str:
        raise HTTPException(status_code=400, detail="Command cannot be empty")

    # Command whitelist safety check
    is_allowed = any(cmd_str.startswith(prefix) for prefix in ALLOWED_PREFIXES)
    if not is_allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Only PipelineGuard and safe Git commands can be executed in the web console."
        )

    # Determine execution working directory
    target_dir = Path(req.repo_path) if req.repo_path else Path.cwd()
    if not target_dir.exists():
        target_dir = Path.cwd()

    start = time.monotonic()

    # Environment
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["TERM"] = "xterm-256color"

    try:
        # Split command safely
        import shlex
        args = shlex.split(cmd_str, posix=(os.name != "nt"))

        res = subprocess.run(
            args,
            cwd=str(target_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
            env=env,
            shell=(os.name == "nt"),
        )
        duration_ms = int((time.monotonic() - start) * 1000)

        return {
            "command": cmd_str,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "returncode": res.returncode,
            "duration_ms": duration_ms,
            "cwd": str(target_dir),
        }
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="Command execution timed out after 45s.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Execution failed: {str(e)}")
