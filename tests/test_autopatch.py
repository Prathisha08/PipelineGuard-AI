"""
Tests for PipelineGuard AI Auto-Patch Engine.
"""

from pathlib import Path
from pipelineguard.scanner.models import Finding, ScanReport
from pipelineguard.scanner.autopatch import (
    generate_patches_for_report,
    apply_patch,
    format_patch_display,
)


def test_secret_auto_patch(tmp_path: Path):
    # Create sample python file with hardcoded password like the user's snippet
    py_file = tmp_path / "main3.py"
    py_file.write_text(
        '# Gmail config\n'
        'GMAIL_SENDER = "prathishar23cys@srishakthi.ac.in"\n'
        'GMAIL_PASSWORD = "kaimqvrthnevvojh"\n'
        'USERS_FILE = "users.json"\n',
        encoding="utf-8"
    )

    finding = Finding(
        rule_id="SEC-016",
        severity="CRITICAL",
        category="Password",
        module="secrets",
        file="main3.py",
        line=3,
        match="ka************jh",
        description="Hardcoded Password in Code",
        remediation="Use environment variables.",
    )

    report = ScanReport(repo_root=str(tmp_path), findings=[finding])
    patches = generate_patches_for_report(report, str(tmp_path))

    assert len(patches) == 1
    p = patches[0]
    assert p.file == "main3.py"
    assert p.line == 3
    assert 'os.getenv("GMAIL_PASSWORD"' in p.replacement_line

    # Apply the patch
    success, err = apply_patch(p, str(tmp_path))
    assert success is True
    assert err is None

    # Verify main3.py was patched
    patched_code = py_file.read_text(encoding="utf-8")
    assert 'GMAIL_PASSWORD = os.getenv("GMAIL_PASSWORD", "")' in patched_code
    assert "import os" in patched_code

    # Verify .env was created with the secret
    env_file = tmp_path / ".env"
    assert env_file.exists()
    assert 'GMAIL_PASSWORD="kaimqvrthnevvojh"' in env_file.read_text(encoding="utf-8")

    # Verify .gitignore contains .env
    gi_file = tmp_path / ".gitignore"
    assert gi_file.exists()
    assert ".env" in gi_file.read_text(encoding="utf-8")


def test_dependency_auto_patch(tmp_path: Path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("requests==2.20.0\nurllib3==1.24.1\n", encoding="utf-8")

    finding = Finding(
        rule_id="DEP-001",
        severity="HIGH",
        category="Vulnerable Dependency",
        module="dependencies",
        file="requirements.txt",
        line=1,
        match="requests==2.20.0",
        description="Vulnerable requests package",
        remediation="Upgrade to requests>=2.31.0",
        fixed_version="2.31.0",
        package_name="requests",
    )

    report = ScanReport(repo_root=str(tmp_path), findings=[finding])
    patches = generate_patches_for_report(report, str(tmp_path))

    assert len(patches) == 1
    p = patches[0]
    assert "requests>=2.31.0" in p.replacement_line

    success, err = apply_patch(p, str(tmp_path))
    assert success is True
    assert "requests>=2.31.0" in req_file.read_text(encoding="utf-8")


def test_workflow_auto_patch(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf_file = wf_dir / "ci.yml"
    wf_file.write_text("name: Build\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n", encoding="utf-8")

    finding = Finding(
        rule_id="CICD-001",
        severity="HIGH",
        category="Excessive Permissions",
        module="cicd",
        file=".github/workflows/ci.yml",
        line=2,
        match="permissions: write-all",
        description="Excessive workflow permissions",
        remediation="Use contents: read",
    )

    report = ScanReport(repo_root=str(tmp_path), findings=[finding])
    patches = generate_patches_for_report(report, str(tmp_path))

    assert len(patches) == 1
    success, err = apply_patch(patches[0], str(tmp_path))
    assert success is True
    assert "contents: read" in wf_file.read_text(encoding="utf-8")
