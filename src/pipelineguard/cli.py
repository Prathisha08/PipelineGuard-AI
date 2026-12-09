"""
PipelineGuard AI - Unified Command Line Interface
Usage:
  pipelineguard init
  pipelineguard scan [--all | --staged | --secrets | --dependencies | --workflows | --pr BASE]
  pipelineguard scan-url <https://github.com/owner/repo>
  pipelineguard report [--json | --sarif]
  pipelineguard install-hook
  pipelineguard uninstall-hook
  pipelineguard status
  pipelineguard config
  pipelineguard login
  pipelineguard watch
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from .scanner.orchestrator import run_full_scan, format_terminal_report
from .scanner.github_scanner import scan_github_repository
from .scanner.models import ScanReport
from .scanner.report_generator import (
    generate_html_report,
    save_html_report,
    generate_sarif_report,
    generate_csv_report,
    generate_json_report,
    generate_markdown_report,
    save_report_file,
)
from .hooks.installer import install_pre_commit_hook, uninstall_pre_commit_hook
from .config import load_config, save_default_config, find_config_file


def get_repo_dir(custom_path: Optional[str] = None) -> Path:
    return Path(custom_path or os.getcwd()).resolve()


# ─── Commands ─────────────────────────────────────────────────────────────────

def cmd_init(args):
    """Initialize PipelineGuard configuration and install pre-commit hook."""
    repo = get_repo_dir(args.repo)
    print("🛡️  Initializing PipelineGuard AI...")

    # 1. Config file
    cfg_file = find_config_file(repo)
    if not cfg_file:
        saved = save_default_config(repo)
        print(f"✅ Created configuration file: {saved.name}")
    else:
        print(f"ℹ️  Configuration file already exists: {cfg_file.name}")

    # 2. Pre-commit hook
    if (repo / ".git").exists():
        msg = install_pre_commit_hook(repo)
        print(msg)
    else:
        print("ℹ️  Not a git repository root. Skipping pre-commit hook installation.")

    print("\n🎉 PipelineGuard AI successfully initialized! Your repository commits are now protected.")


def cmd_scan(args):
    """Run security scan on staged changes, full repository, or specific modules."""
    # Check if user passed a URL (e.g. `pipelineguard scan url https://...` or `pipelineguard scan https://...`)
    for f in (args.files or []):
        if f.startswith(("http://", "https://", "git@")):
            args.url = f
            return cmd_scan_url(args)

    repo = get_repo_dir(args.repo)

    # Determine active modules
    modules = None
    if args.secrets:
        modules = ["secrets"]
    elif args.dependencies:
        modules = ["dependencies"]
    elif args.workflows:
        modules = ["cicd"]

    # Determine scan type
    if args.pr:
        scan_type = "pr"
        base_branch = args.pr
    elif args.all or getattr(args, "full", False):
        scan_type = "all"
        base_branch = None
    elif args.staged or not args.files:
        scan_type = "staged"
        base_branch = None
    else:
        scan_type = "file"
        base_branch = None

    override = bool(args.allow_risk)
    reason = args.allow_risk if override else None

    report = run_full_scan(
        repo_root=str(repo),
        files=args.files,
        scan_type=scan_type,
        base_branch=base_branch,
        modules=modules,
        allow_override=override,
        override_reason=reason,
    )

    # Optional severity filter
    if getattr(args, "severity", None):
        target_sevs = {s.strip().upper() for s in args.severity.split(",")}
        report.findings = [f for f in report.findings if f.severity in target_sevs]
        report.total_findings = len([f for f in report.findings if not f.suppressed])

    # Save to .pipelineguard/latest.json
    pg_dir = repo / ".pipelineguard"
    pg_dir.mkdir(exist_ok=True)
    report_json_path = pg_dir / "latest.json"
    report_json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    # Export to requested report files
    if getattr(args, "html", None):
        save_report_file(report, args.html, "html")
        print(f"📄 Saved HTML executive audit report: {args.html}")
    if getattr(args, "sarif_file", None):
        save_report_file(report, args.sarif_file, "sarif")
        print(f"🛡️  Saved SARIF v2.1.0 report: {args.sarif_file}")
    if getattr(args, "csv_file", None):
        save_report_file(report, args.csv_file, "csv")
        print(f"📊 Saved CSV audit report: {args.csv_file}")
    if getattr(args, "json_file", None):
        save_report_file(report, args.json_file, "json")
        print(f"📦 Saved JSON report: {args.json_file}")
    if getattr(args, "markdown", None):
        save_report_file(report, args.markdown, "markdown")
        print(f"📝 Saved Markdown report: {args.markdown}")

    if args.format == "json":
        print(generate_json_report(report))
    elif args.format == "sarif":
        print(json.dumps(generate_sarif_report(report), indent=2))
    elif args.format == "csv":
        print(generate_csv_report(report))
    elif args.format == "markdown":
        print(generate_markdown_report(report))
    else:
        print(format_terminal_report(report, color=not args.no_color))

    # Exit code
    if report.blocked:
        sys.exit(1)
    sys.exit(0)


def cmd_scan_url(args):
    """Scan a remote public GitHub repository URL."""
    url = args.url
    print(f"🛡️  PipelineGuard AI — Scanning remote repository: {url}")
    print("⏳ Cloning shallow snapshot into sandbox and executing security engines...")
    report = scan_github_repository(url)

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_terminal_report(report, color=True))

    if report.blocked:
        sys.exit(1)
    sys.exit(0)


def cmd_report(args):
    """Display or output the last scan report in multiple formats."""
    repo = get_repo_dir(args.repo)
    report_path = repo / ".pipelineguard" / "latest.json"

    if not report_path.exists():
        # Check fallback in legacy reports/latest.json
        fallback = repo / "reports" / "latest.json"
        if fallback.exists():
            report_path = fallback
        else:
            print("ℹ️  No scan report found. Run `pipelineguard scan` first.")
            return

    data = json.loads(report_path.read_text(encoding="utf-8"))
    report = ScanReport.from_dict(data)

    # Save to requested file outputs
    if getattr(args, "html", None):
        save_report_file(report, args.html, "html")
        print(f"📄 Saved HTML executive audit report: {args.html}")
        return
    if getattr(args, "sarif_file", None):
        save_report_file(report, args.sarif_file, "sarif")
        print(f"🛡️  Saved SARIF v2.1.0 report: {args.sarif_file}")
        return
    if getattr(args, "csv_file", None):
        save_report_file(report, args.csv_file, "csv")
        print(f"📊 Saved CSV audit report: {args.csv_file}")
        return
    if getattr(args, "json_file", None):
        save_report_file(report, args.json_file, "json")
        print(f"📦 Saved JSON report: {args.json_file}")
        return
    if getattr(args, "markdown", None):
        save_report_file(report, args.markdown, "markdown")
        print(f"📝 Saved Markdown report: {args.markdown}")
        return

    # Print to stdout in requested format
    fmt = getattr(args, "format", "terminal")
    if args.json or fmt == "json":
        print(generate_json_report(report))
    elif fmt == "sarif":
        print(json.dumps(generate_sarif_report(report), indent=2))
    elif fmt == "csv":
        print(generate_csv_report(report))
    elif fmt == "markdown":
        print(generate_markdown_report(report))
    else:
        print(format_terminal_report(report))


def cmd_fix(args):
    """Automatically patch and remediate detected security vulnerabilities."""
    repo = get_repo_dir(args.repo)

    if getattr(args, "report", False):
        report_md = repo / "remediation_report.md"
        if report_md.exists():
            print(report_md.read_text(encoding="utf-8", errors="replace"))
            return
        report_json = repo / "remediation_report.json"
        if report_json.exists():
            print(report_json.read_text(encoding="utf-8", errors="replace"))
            return
        print("ℹ️  No previous remediation report found. Run `pipelineguard fix` first.")
        return

    from .remediation import run_autonomous_fix_loop

    dry_run = getattr(args, "dry_run", False)
    interactive = getattr(args, "interactive", False)
    run_tests = not getattr(args, "no_test", False)

    print("⚡ PipelineGuard AI — Autonomous Auto-Patch Remediation Engine")
    print(f"📁 Analyzing and remediating repository: {repo}")

    rem_report, initial_scan, final_scan = run_autonomous_fix_loop(
        repo_root=repo,
        max_iterations=5,
        dry_run=dry_run,
        interactive=interactive,
        run_tests=run_tests,
        progress_callback=print,
    )

    print(f"\n🎉 Autonomous Remediation Complete across {rem_report.total_cycles} cycle(s)!")
    print(f"   • Patches Applied & Verified : {rem_report.patches_verified_count}")
    print(f"   • Initial Findings           : {rem_report.total_findings_initial} (Grade: {rem_report.original_grade})")
    print(f"   • Final Findings             : {rem_report.total_findings_final} (Grade: {rem_report.final_grade})")
    if rem_report.remaining_findings:
        print(f"\n⚠️  {len(rem_report.remaining_findings)} remaining finding(s) require manual action. See 'remediation_report.md'.")
    else:
        print("\n✅ Zero remaining automatically remediable vulnerabilities! Project is hardened.")


def cmd_install_hook(args):
    """Install pre-commit hook into git repository."""
    repo = get_repo_dir(args.repo)
    msg = install_pre_commit_hook(repo)
    print(msg)


def cmd_uninstall_hook(args):
    """Remove pre-commit hook."""
    repo = get_repo_dir(args.repo)
    msg = uninstall_pre_commit_hook(repo)
    print(msg)


def cmd_status(args):
    """Show current repository protection status."""
    repo = get_repo_dir(args.repo)
    print("\n🛡️  PIPELINEGUARD AI STATUS")
    print(f"   Repository   : {repo}")

    # Check hook
    hook_file = repo / ".git" / "hooks" / "pre-commit"
    if hook_file.exists():
        content = hook_file.read_text(encoding="utf-8", errors="ignore")
        if "PipelineGuard" in content:
            print("   Git Hook     : 🟢 Active (installed at .git/hooks/pre-commit)")
        else:
            print("   Git Hook     : 🟡 Other hook present (not PipelineGuard)")
    else:
        print("   Git Hook     : 🔴 Not installed (Run `pipelineguard install-hook`)")

    # Check config
    cfg_file = find_config_file(repo)
    if cfg_file:
        print(f"   Config File  : 🟢 {cfg_file.name}")
    else:
        print("   Config File  : ⚪ Default settings (Run `pipelineguard init` to customize)")

    # Check last scan
    rep_file = repo / ".pipelineguard" / "latest.json"
    if rep_file.exists():
        try:
            d = json.loads(rep_file.read_text(encoding="utf-8"))
            print(f"   Last Scan    : {d.get('timestamp')} (Risk Score: {d.get('risk_score')}/100, Grade: {d.get('security_grade')})")
            print(f"   Last Verdict : {'⛔ BLOCKED' if d.get('blocked') else '✅ ALLOWED'}")
            print(f"   Findings     : {d.get('total_findings')} (Critical: {d.get('critical')}, High: {d.get('high')}, Medium: {d.get('medium')}, Low: {d.get('low')})")
        except Exception:
            pass

    # Check last remediation
    rem_file = repo / "remediation_report.json"
    if rem_file.exists():
        try:
            r = json.loads(rem_file.read_text(encoding="utf-8"))
            print(f"   Remediation  : {r.get('patches_verified_count', 0)} verified patch(es) applied ({r.get('total_cycles', 0)} cycles)")
            print(f"   Grade Delta  : {r.get('original_grade')} ➔ {r.get('final_grade')}")
            print(f"   Risk Delta   : {r.get('original_risk_score')}/100 ➔ {r.get('final_risk_score')}/100")
        except Exception:
            pass
    print()


def cmd_config(args):
    """Display or edit current configuration."""
    repo = get_repo_dir(args.repo)
    cfg = load_config(str(repo))
    cfg_file = find_config_file(repo)
    if cfg_file:
        print(f"Loaded config from: {cfg_file}")
    else:
        print("Using standard built-in defaults:")
    print(json.dumps(cfg, indent=2))


def cmd_login(args):
    """Authenticate CLI with PipelineGuard SaaS backend."""
    token = args.token or input("Enter your PipelineGuard API token: ").strip()
    endpoint = args.endpoint or "http://localhost:8765"

    creds_dir = Path.home() / ".pipelineguard"
    creds_dir.mkdir(parents=True, exist_ok=True)
    creds_file = creds_dir / "credentials.json"
    creds_file.write_text(json.dumps({"endpoint": endpoint, "token": token}, indent=2), encoding="utf-8")
    print(f"✅ Successfully logged in. Credentials stored at {creds_file}")


def cmd_watch(args):
    """Watch files and auto-scan on change."""
    repo = get_repo_dir(args.repo)
    print(f"👀 PipelineGuard AI Watch Mode active on {repo}")
    print("   Watching for file modifications. Press Ctrl+C to stop.\n")

    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler

        class ChangeHandler(FileSystemEventHandler):
            def __init__(self):
                self.last_run = 0

            def on_modified(self, event):
                if event.is_directory or ".git" in event.src_path or ".pipelineguard" in event.src_path:
                    return
                # Debounce 1.5s
                now = time.time()
                if now - self.last_run < 1.5:
                    return
                self.last_run = now

                print(f"\n🔄 Change detected: {event.src_path}")
                report = run_full_scan(repo_root=str(repo), scan_type="staged")
                print(format_terminal_report(report, color=True))

        observer = Observer()
        observer.schedule(ChangeHandler(), str(repo), recursive=True)
        observer.start()
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping watch mode.")
        observer.stop()
        observer.join()
    except ImportError:
        print("❌ 'watchdog' package not found. Run: pip install watchdog")


def cmd_serve(args):
    """Start the FastAPI backend and web dashboard server."""
    port = args.port or 8765
    host = args.host or "0.0.0.0"
    print(f"\n🛡️  PipelineGuard AI Server starting on http://localhost:{port}")
    print(f"   API Docs  : http://localhost:{port}/docs")
    print(f"   Dashboard : http://localhost:{port}/\n")
    try:
        import uvicorn
        uvicorn.run("pipelineguard.api.app:app", host=host, port=port, reload=False)
    except Exception as e:
        print(f"❌ Server error: {e}")
        sys.exit(1)


# ─── Main CLI Parser ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="pipelineguard",
        description="🛡️  PipelineGuard AI — Production-Ready GitHub Security and DevSecOps Platform",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Initialize PipelineGuard in the repository")
    p_init.add_argument("--repo", help="Target repository directory")
    p_init.set_defaults(func=cmd_init)

    # scan
    p_scan = sub.add_parser("scan", help="Scan repository changes for security issues")
    p_scan.add_argument("files", nargs="*", help="Specific files to scan")
    p_scan.add_argument("--repo", help="Target repository directory")
    p_scan.add_argument("--all", action="store_true", help="Scan entire repository")
    p_scan.add_argument("--full", action="store_true", help="Perform a full repository security assessment (alias for --all)")
    p_scan.add_argument("--severity", help="Filter results by severity (e.g. critical,high)")
    p_scan.add_argument("--staged", action="store_true", help="Scan git staged changes (default)")
    p_scan.add_argument("--secrets", action="store_true", help="Scan only for secret leakage")
    p_scan.add_argument("--dependencies", action="store_true", help="Scan only for vulnerable dependencies")
    p_scan.add_argument("--workflows", action="store_true", help="Scan only CI/CD workflows")
    p_scan.add_argument("--pr", metavar="BASE", help="Scan PR diff against BASE branch")
    p_scan.add_argument("--format", choices=["terminal", "json", "sarif", "csv", "markdown"], default="terminal", help="Output format")
    p_scan.add_argument("--html", metavar="FILE", help="Save interactive HTML executive audit report to FILE")
    p_scan.add_argument("--sarif-file", metavar="FILE", help="Save SARIF v2.1.0 report to FILE")
    p_scan.add_argument("--csv-file", metavar="FILE", help="Save CSV compliance report to FILE")
    p_scan.add_argument("--json-file", metavar="FILE", help="Save raw JSON report to FILE")
    p_scan.add_argument("--markdown", metavar="FILE", help="Save Markdown audit report to FILE")
    p_scan.add_argument("--allow-risk", metavar="REASON", help="Audited override with justification reason")
    p_scan.add_argument("--no-color", action="store_true", help="Disable colored output")
    p_scan.set_defaults(func=cmd_scan)

    # scan-url
    p_url = sub.add_parser("scan-url", help="Scan a public GitHub repository by URL")
    p_url.add_argument("url", help="GitHub URL (e.g. https://github.com/owner/repo)")
    p_url.add_argument("--format", choices=["terminal", "json", "sarif", "csv", "markdown"], default="terminal", help="Output format")
    p_url.set_defaults(func=cmd_scan_url)

    # report
    p_rep = sub.add_parser("report", help="Display or export latest security report")
    p_rep.add_argument("--repo", help="Target repository directory")
    p_rep.add_argument("--format", choices=["terminal", "json", "sarif", "csv", "markdown"], default="terminal", help="Output format")
    p_rep.add_argument("--json", action="store_true", help="Print as raw JSON")
    p_rep.add_argument("--html", metavar="FILE", help="Export to interactive HTML audit file")
    p_rep.add_argument("--sarif-file", metavar="FILE", help="Export to SARIF v2.1.0 file")
    p_rep.add_argument("--csv-file", metavar="FILE", help="Export to CSV compliance spreadsheet")
    p_rep.add_argument("--json-file", metavar="FILE", help="Export to JSON file")
    p_rep.add_argument("--markdown", metavar="FILE", help="Export to Markdown summary file")
    p_rep.set_defaults(func=cmd_report)

    # fix / patch
    p_fix = sub.add_parser("fix", help="Automatically patch and remediate detected security vulnerabilities")
    p_fix.add_argument("--repo", help="Target repository directory")
    p_fix.add_argument("--all", "-a", action="store_true", help="Scan entire repository for auto-patches")
    p_fix.add_argument("--dry-run", action="store_true", help="Preview proposed patches without modifying files")
    p_fix.add_argument("--apply", action="store_true", help="Apply approved patches without prompting")
    p_fix.add_argument("--interactive", action="store_true", help="Request approval for each applicable patch")
    p_fix.add_argument("--report", action="store_true", help="Display the remediation report")
    p_fix.add_argument("--no-test", action="store_true", help="Skip running project tests during remediation")
    p_fix.add_argument("--yes", "-y", action="store_true", help="Automatically accept and apply all patches without prompting")
    p_fix.set_defaults(func=cmd_fix)

    p_patch = sub.add_parser("patch", help="Alias for fix: automatically remediate detected vulnerabilities")
    p_patch.add_argument("--repo", help="Target repository directory")
    p_patch.add_argument("--all", "-a", action="store_true", help="Scan entire repository for auto-patches")
    p_patch.add_argument("--dry-run", action="store_true", help="Preview proposed patches without modifying files")
    p_patch.add_argument("--apply", action="store_true", help="Apply approved patches without prompting")
    p_patch.add_argument("--interactive", action="store_true", help="Request approval for each applicable patch")
    p_patch.add_argument("--report", action="store_true", help="Display the remediation report")
    p_patch.add_argument("--no-test", action="store_true", help="Skip running project tests during remediation")
    p_patch.add_argument("--yes", "-y", action="store_true", help="Automatically accept and apply all patches without prompting")
    p_patch.set_defaults(func=cmd_fix)

    # install-hook
    p_inst = sub.add_parser("install-hook", help="Install Git pre-commit hook")
    p_inst.add_argument("--repo", help="Target repository directory")
    p_inst.set_defaults(func=cmd_install_hook)

    # uninstall-hook
    p_uninst = sub.add_parser("uninstall-hook", help="Uninstall Git pre-commit hook")
    p_uninst.add_argument("--repo", help="Target repository directory")
    p_uninst.set_defaults(func=cmd_uninstall_hook)

    # status
    p_stat = sub.add_parser("status", help="Show current protection status and posture")
    p_stat.add_argument("--repo", help="Target repository directory")
    p_stat.set_defaults(func=cmd_status)

    # config
    p_cfg = sub.add_parser("config", help="View or inspect configuration")
    p_cfg.add_argument("--repo", help="Target repository directory")
    p_cfg.set_defaults(func=cmd_config)

    # login
    p_login = sub.add_parser("login", help="Authenticate with PipelineGuard cloud")
    p_login.add_argument("--token", help="API token")
    p_login.add_argument("--endpoint", help="Cloud backend URL")
    p_login.set_defaults(func=cmd_login)

    # watch
    p_watch = sub.add_parser("watch", help="Continuously watch files and auto-scan on change")
    p_watch.add_argument("--repo", help="Target repository directory")
    p_watch.set_defaults(func=cmd_watch)

    # serve
    p_serve = sub.add_parser("serve", help="Start the SaaS dashboard and API server")
    p_serve.add_argument("--port", type=int, default=8765, help="Port (default: 8765)")
    p_serve.add_argument("--host", default="0.0.0.0", help="Host interface (default: 0.0.0.0)")
    p_serve.set_defaults(func=cmd_serve)

    # Normalize single dash long flags like -all -> --all
    normalized_argv = []
    for arg in sys.argv[1:]:
        if arg == "-all":
            normalized_argv.append("--all")
        else:
            normalized_argv.append(arg)

    args = parser.parse_args(normalized_argv)
    args.func(args)


if __name__ == "__main__":
    main()
