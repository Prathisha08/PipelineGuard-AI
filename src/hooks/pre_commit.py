#!/usr/bin/env python3
"""
PipelineGuard AI - Pre-commit Git Hook
Install: copy to .git/hooks/pre-commit (chmod +x on Linux/Mac)
         or run: python pipelineguard.py install
"""

import sys
import os

# Add src to path so scanners are importable when run as git hook
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from scanner.orchestrator import run_full_scan, format_terminal_report, save_report_json


REPORT_PATH = os.path.join(os.path.dirname(__file__), "reports", "latest.json")


def main():
    repo_root = os.getcwd()
    report = run_full_scan(repo_root=repo_root)

    # Always print terminal report
    print(format_terminal_report(report))

    # Save JSON report for dashboard
    save_report_json(report, REPORT_PATH)

    # Exit 1 to BLOCK the commit if critical/high issues found
    if report.blocked:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
