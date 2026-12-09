"""
End-to-End Integration test for real Git pre-commit hook execution.
Verifies that blocking findings block git commit with exit code 1,
and clean commits succeed with exit code 0.
"""

import os
import subprocess
import tempfile
import pytest
from pathlib import Path

from pipelineguard.hooks.installer import install_pre_commit_hook, uninstall_pre_commit_hook


def run_git(args, cwd):
    return subprocess.run(
        ["git"] + args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def test_git_hook_lifecycle():
    with tempfile.TemporaryDirectory(prefix="pg_test_git_") as tmpdir:
        repo_dir = Path(tmpdir)

        # 1. Initialize git repo
        r = run_git(["init"], repo_dir)
        assert r.returncode == 0
        run_git(["config", "user.name", "Tester"], repo_dir)
        run_git(["config", "user.email", "tester@pipelineguard.ai"], repo_dir)

        # 2. Install PipelineGuard hook
        msg = install_pre_commit_hook(repo_dir)
        hook_path = repo_dir / ".git" / "hooks" / "pre-commit"
        assert hook_path.exists()

        # 3. Clean commit should SUCCEED (exit code 0)
        (repo_dir / "clean.py").write_text("print('Safe code')", encoding="utf-8")
        run_git(["add", "clean.py"], repo_dir)
        commit_res = run_git(["commit", "-m", "Clean commit"], repo_dir)
        assert commit_res.returncode == 0

        # 4. Vulnerable commit with secret should be BLOCKED (exit code 1)
        (repo_dir / "leak.py").write_text("aws_key = 'AKIAIOSFODNN7EXAMPLE'", encoding="utf-8")
        run_git(["add", "leak.py"], repo_dir)
        blocked_res = run_git(["commit", "-m", "Leaky commit"], repo_dir)
        assert blocked_res.returncode != 0
        output = (blocked_res.stdout or "") + (blocked_res.stderr or "")
        assert "COMMIT REJECTED" in output or "Commit aborted" in output or "SECURITY SCAN FAILED" in output

        # 5. Fix the secret and retry -> should SUCCEED (exit code 0)
        (repo_dir / "leak.py").write_text("import os\naws_key = os.environ.get('AWS_KEY')", encoding="utf-8")
        run_git(["add", "leak.py"], repo_dir)
        fixed_res = run_git(["commit", "-m", "Fixed commit"], repo_dir)
        assert fixed_res.returncode == 0

        # 6. Uninstall hook
        uninst_msg = uninstall_pre_commit_hook(repo_dir)
        assert not hook_path.exists()


def test_fix_and_verified_commit_workflow():
    """
    Validates the exact workflow:
    1. A vulnerable commit is attempted and blocked by PipelineGuard hook.
    2. pipelineguard fix is executed, which patches and automatically stages verified fixes.
    3. git commit is re-attempted.
    4. Hook verifies zero blocking vulnerabilities and permits the commit!
    """
    from pipelineguard.remediation.loop import run_autonomous_fix_loop

    with tempfile.TemporaryDirectory(prefix="pg_test_workflow_") as tmpdir:
        repo_dir = Path(tmpdir)

        # 1. Initialize git repo and install hook
        run_git(["init"], repo_dir)
        run_git(["config", "user.name", "Security Tester"], repo_dir)
        run_git(["config", "user.email", "security@pipelineguard.ai"], repo_dir)
        install_pre_commit_hook(repo_dir)

        # 2. Stage a vulnerable file (hardcoded AWS key + insecure subprocess shell)
        vuln_file = repo_dir / "service.py"
        vuln_file.write_text(
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n\ndef ping(host):\n    import subprocess\n    subprocess.call("ping -c 1 " + host, shell=True)\n',
            encoding="utf-8"
        )
        run_git(["add", "service.py"], repo_dir)

        # 3. Commit should be BLOCKED because vulnerabilities are present
        res_blocked = run_git(["commit", "-m", "Insecure code"], repo_dir)
        assert res_blocked.returncode != 0
        comb_blocked = (res_blocked.stdout or "") + (res_blocked.stderr or "")
        assert "COMMIT REJECTED" in comb_blocked or "Commit aborted" in comb_blocked

        # 4. Run pipelineguard fix
        report, init_scan, final_scan = run_autonomous_fix_loop(
            repo_root=repo_dir,
            dry_run=False,
            interactive=False,
            max_iterations=3,
            run_tests=False,
        )
        assert report.patches_verified_count > 0

        # 5. Execute git commit -> MUST SUCCEED because fix was verified and auto-staged!
        res_allowed = run_git(["commit", "-m", "Fix security vulnerabilities"], repo_dir)
        comb_allowed = (res_allowed.stdout or "") + (res_allowed.stderr or "")

        assert res_allowed.returncode == 0
        assert "PIPELINEGUARD SECURITY VERIFICATION" in comb_allowed
        assert "Security verification passed." in comb_allowed
        assert "Git commit permitted." in comb_allowed

        # 6. Verify commit exists in git log
        log_res = run_git(["log", "-1", "--oneline"], repo_dir)
        assert log_res.returncode == 0
        assert "Fix security vulnerabilities" in log_res.stdout
