"""
PipelineGuard AI - Autonomous Auto-Remediation & SAST/IaC Test Suite
Validates the full Copilot-style autonomous fixing loop:
SCAN -> ANALYZE -> GENERATE PATCH -> VALIDATE -> APPLY -> TEST -> RESCAN -> REPEAT
"""

import ast
import json
import os
import shutil
import tempfile
from pathlib import Path
import pytest

from pipelineguard.scanner.orchestrator import run_full_scan
from pipelineguard.scanner.sast import scan_sast_content
from pipelineguard.scanner.iac import scan_iac_content
from pipelineguard.scanner.secrets import mask_secret
from pipelineguard.remediation.context import CodeContextExtractor
from pipelineguard.remediation.registry import RemediationRegistry
from pipelineguard.remediation.patcher import AtomicPatcher
from pipelineguard.remediation.ai_provider import get_ai_provider, NoopAIProvider
from pipelineguard.remediation.loop import run_autonomous_fix_loop
from pipelineguard.remediation.reporting import RemediationReportGenerator


def test_sast_detection_rules():
    """Verify SAST detection on classic injection, crypto, and auth flaws."""
    python_snippet = '''
import hashlib
import sqlite3
import subprocess

def bad_stuff(user_input):
    h = hashlib.md5(user_input.encode()).hexdigest()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_input}")
    subprocess.call("cat " + user_input, shell=True)
    return h
'''
    findings = scan_sast_content(python_snippet, "app/vulnerable.py")
    rule_ids = {f.rule_id for f in findings}

    assert "CRYPTO-001" in rule_ids  # MD5
    assert "INJ-001" in rule_ids     # SQL Injection
    assert "INJ-003" in rule_ids or "INJ-004" in rule_ids  # Command/Shell injection


def test_iac_detection_rules():
    """Verify Docker, Terraform, and Config vulnerability detections."""
    dockerfile = """
FROM python:3.10
USER root
RUN pip install flask
CMD ["python", "app.py"]
"""
    findings = scan_iac_content(dockerfile, "Dockerfile")
    assert any(f.rule_id == "DOCKER-001" for f in findings)

    tf_content = """
resource "aws_security_group" "allow_all" {
  cidr_blocks = ["0.0.0.0/0"]
}
"""
    tf_findings = scan_iac_content(tf_content, "main.tf")
    assert any(f.rule_id == "IAC-002" for f in tf_findings)

    config_content = """
DEBUG = True
SECRET_KEY = "dummy"
"""
    cfg_findings = scan_iac_content(config_content, "settings.py")
    assert any(f.rule_id == "CONFIG-001" for f in cfg_findings)


def test_code_context_extractor():
    """Verify AST parsing and context extraction."""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "test.py"
        p.write_text(
            """import os

def calculate():
    # calculation
    x = 10
    return x
""",
            encoding="utf-8"
        )
        ctx = CodeContextExtractor.extract_context(p, line_no=5)
        assert ctx is not None
        assert ctx.indentation == "    "
        assert "os" in ctx.imported_modules
        assert ctx.enclosing_function == "calculate"


def test_ai_provider_safe_defaults():
    """Verify AI provider safely defaults to Noop and masks all credentials."""
    provider = get_ai_provider()
    assert isinstance(provider, NoopAIProvider)
    assert provider.generate_remediation({}, None) is None

    # Secret masking test
    masked = mask_secret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    assert "*" in masked


def test_autonomous_fix_loop_end_to_end():
    """
    Full integration test of the autonomous fix loop:
    1. Sets up a repo with multiple remediable vulnerabilities.
    2. Runs run_autonomous_fix_loop.
    3. Confirms files were patched, syntax is verified, and reports are generated.
    """
    with tempfile.TemporaryDirectory(prefix="pg_test_loop_") as tmpdir:
        repo_dir = Path(tmpdir)

        # 1. Write hardcoded secret in Python file
        py_file = repo_dir / "service.py"
        py_file.write_text(
            '''import os

AWS_SECRET = "AKIAIOSFODNN7EXAMPLE"
DEBUG = True

def run():
    print("Service running...")
''',
            encoding="utf-8"
        )

        # 2. Write outdated dependency in requirements.txt
        req_file = repo_dir / "requirements.txt"
        req_file.write_text("urllib3==1.26.4\nrequests==2.25.0\n", encoding="utf-8")

        # 3. Write insecure GitHub Actions workflow
        workflow_dir = repo_dir / ".github" / "workflows"
        workflow_dir.mkdir(parents=True)
        wf_file = workflow_dir / "ci.yml"
        wf_file.write_text(
            """name: CI
on: [push]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
""",
            encoding="utf-8"
        )

        # 4. Run autonomous fix loop
        report, initial_scan, final_scan = run_autonomous_fix_loop(
            repo_root=repo_dir,
            dry_run=False,
            interactive=False,
            max_iterations=3,
            run_tests=False,
        )

        # Assertions on remediation cycles
        assert report.total_cycles >= 1
        assert report.total_findings_initial > 0
        assert report.patches_applied_count > 0

        # Assert files were patched
        updated_py = py_file.read_text(encoding="utf-8")
        # AKIA should no longer be plaintext in code
        assert "AKIAIOSFODNN7EXAMPLE" not in updated_py
        # Should parse cleanly as Python AST
        ast.parse(updated_py)

        # Requirements should have updated urllib3
        updated_req = req_file.read_text(encoding="utf-8")
        assert "1.26.4" not in updated_req

        # Workflow permissions should no longer be write-all
        updated_wf = wf_file.read_text(encoding="utf-8")
        assert "permissions: write-all" not in updated_wf

        # Assert reports generated
        reports_dir = repo_dir / ".pipelineguard"
        assert (reports_dir / "scan_report.json").exists()
        assert (reports_dir / "remediation_report.json").exists()
        assert (reports_dir / "remediation_report.md").exists()

        md_content = (reports_dir / "remediation_report.md").read_text(encoding="utf-8")
        assert "Vulnerability Coverage Matrix" in md_content
        assert "INJ-001 to INJ-015" in md_content
        assert "Remediation Summary" in md_content
