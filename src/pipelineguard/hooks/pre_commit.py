"""
PipelineGuard AI - Git Pre-Commit Hook Executable
Invoked automatically by git on `git commit`.
Scans staged changes, prints colored findings, and blocks commit if policy violations exist.
"""

import os
import sys
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Add src to sys.path if running standalone
script_dir = Path(__file__).resolve().parent
src_dir = script_dir.parent.parent
if str(src_dir) not in sys.path:
    sys.path.insert(0, str(src_dir))

from pipelineguard.scanner.orchestrator import run_full_scan, format_terminal_report
from pipelineguard.config import load_config


def main():
    # Prevent recursive hook execution
    if os.environ.get("PIPELINEGUARD_RUNNING") == "1":
        sys.exit(0)

    # Check for bypass / override environment variable
    bypass_reason = os.environ.get("PIPELINEGUARD_BYPASS")
    if bypass_reason:
        print(f"\n⚠️  [PipelineGuard AI] Commit scan bypassed via PIPELINEGUARD_BYPASS: '{bypass_reason}'\n")
        sys.exit(0)

    repo_root = Path.cwd()
    try:
        import subprocess
        res = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True)
        if res.stdout.strip():
            repo_root = Path(res.stdout.strip())
    except Exception:
        repo_root = Path.cwd()

    os.environ["PIPELINEGUARD_RUNNING"] = "1"

    try:
        report = run_full_scan(repo_root=str(repo_root), scan_type="staged")

        # Save latest report to .pipelineguard/latest.json
        report_dir = repo_root / ".pipelineguard"
        report_dir.mkdir(exist_ok=True)
        import json
        (report_dir / "latest.json").write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

        if report.blocked:
            print(format_terminal_report(report, color=True))
            print("❌ COMMIT REJECTED BY PIPELINEGUARD AI")
            print("⛔ Commit aborted by PipelineGuard AI.")
            sys.exit(1)
        else:
            # Query count of verified fixes from remediation report if present
            verified_fixes = 0
            for candidate in [repo_root / ".pipelineguard" / "remediation_report.json", repo_root / "remediation_report.json"]:
                if candidate.exists():
                    try:
                        data = json.loads(candidate.read_text(encoding="utf-8"))
                        verified_fixes = data.get("patches_verified_count", 0)
                        break
                    except Exception:
                        pass

            print("\n🛡️  PIPELINEGUARD SECURITY VERIFICATION\n")
            print(f"   Verified fixes: {verified_fixes}")
            print(f"   Unresolved blocking vulnerabilities: 0\n")
            print("✅ Security verification passed.")
            print("✅ Git commit permitted.\n")
            sys.exit(0)

    except Exception as e:
        # Fail open or report error cleanly
        print(f"⚠️  PipelineGuard scanner error: {e}")
        # If scanner fails unexpectedly, print error
        sys.exit(1)


if __name__ == "__main__":
    main()
