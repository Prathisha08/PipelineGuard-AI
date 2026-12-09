"""
PipelineGuard AI - Standalone HTML & SARIF Report Generator
Generates self-contained, interactive HTML executive reports and standard SARIF files.
"""

import json
from pathlib import Path
from typing import Dict, Any, List
from .models import ScanReport, Finding, SEVERITY_ORDER


def generate_html_report(report: ScanReport) -> str:
    """Generate a self-contained, executive HTML security audit report."""
    crit_count = report.critical
    high_count = report.high
    med_count = report.medium
    low_count = report.low

    grade_colors = {
        "A+": "#10b981",
        "A": "#10b981",
        "B": "#3b82f6",
        "C": "#f59e0b",
        "D": "#f97316",
        "F": "#ef4444",
    }
    grade_color = grade_colors.get(report.security_grade, "#3b82f6")

    status_badge = (
        '<span style="background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); padding: 4px 12px; border-radius: 9999px; font-weight: 700;">⛔ COMMIT BLOCKED</span>'
        if report.blocked
        else '<span style="background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); padding: 4px 12px; border-radius: 9999px; font-weight: 700;">✅ COMMIT ALLOWED</span>'
    )

    findings_rows = []
    for idx, f in enumerate(report.findings, 1):
        sev_color = "#ef4444" if f.severity == "CRITICAL" else ("#f97316" if f.severity == "HIGH" else ("#f59e0b" if f.severity == "MEDIUM" else "#3b82f6"))
        cve_tag = f'<span style="background: rgba(168, 85, 247, 0.2); color: #c084fc; padding: 2px 6px; border-radius: 4px; font-size: 11px; margin-left: 6px;">{f.cve}</span>' if f.cve else ""
        supp_tag = '<span style="background: rgba(234, 179, 8, 0.2); color: #facc15; padding: 2px 6px; border-radius: 4px; font-size: 11px; margin-left: 6px;">SUPPRESSED</span>' if f.suppressed else ""

        match_block = f'<div style="background: #080B20; border: 1px solid #1F294D; padding: 8px 12px; border-radius: 6px; font-family: monospace; font-size: 12px; color: #00BFFF; margin-top: 6px;">Match: {f.match}</div>' if f.match else ""

        findings_rows.append(f"""
        <div style="background: #10152B; border: 1px solid #1F294D; border-radius: 12px; padding: 18px; margin-bottom: 14px;">
          <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 8px;">
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="background: {sev_color}20; color: {sev_color}; border: 1px solid {sev_color}40; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;">{f.severity}</span>
              <span style="font-family: monospace; font-size: 12px; color: #00BFFF;">{f.rule_id}</span>
              <span style="color: #A8B0C8; font-size: 12px;">· {f.category}</span>
              {cve_tag}
              {supp_tag}
            </div>
            <div style="font-family: monospace; font-size: 12px; color: #A8B0C8;">
              {f.file}:{f.line}
            </div>
          </div>
          <div style="color: #FFFFFF; font-weight: 600; font-size: 14px; margin-bottom: 6px;">{f.description}</div>
          {match_block}
          <div style="background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.2); border-radius: 6px; padding: 10px 14px; margin-top: 10px; font-size: 12px; color: #34d399;">
            <strong>Recommended Fix:</strong> {f.remediation}
          </div>
        </div>
        """)

    findings_html = "".join(findings_rows) if findings_rows else '<div style="text-align: center; color: #10b981; padding: 40px; background: #10152B; border-radius: 12px;">✅ No security vulnerabilities detected.</div>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PipelineGuard AI — Security Audit Report</title>
  <style>
    body {{
      background: #080B20;
      color: #FFFFFF;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      margin: 0;
      padding: 30px 20px;
    }}
    .container {{
      max-width: 1000px;
      margin: 0 auto;
    }}
    .card {{
      background: #10152B;
      border: 1px solid #1F294D;
      border-radius: 16px;
      padding: 24px;
      margin-bottom: 24px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
    }}
  </style>
</head>
<body>
  <div class="container">
    
    <!-- Header -->
    <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; margin-bottom: 24px; gap: 16px;">
      <div>
        <div style="font-size: 24px; font-weight: 800; color: #FFFFFF; display: flex; align-items: center; gap: 8px;">
          🛡️ PipelineGuard AI <span style="font-size: 14px; color: #00BFFF; font-weight: 500;">Security Audit Report</span>
        </div>
        <div style="color: #A8B0C8; font-size: 13px; margin-top: 4px;">
          Target: <strong>{report.repo_root}</strong> ({report.scan_type} mode) · Generated on {report.timestamp}
        </div>
      </div>
      <div>
        {status_badge}
      </div>
    </div>

    <!-- Executive Metrics Card -->
    <div class="card">
      <div class="grid">
        <div style="text-align: center; border-right: 1px solid #1F294D; padding: 10px;">
          <div style="color: #A8B0C8; font-size: 12px; margin-bottom: 4px;">Security Grade</div>
          <div style="font-size: 36px; font-weight: 900; color: {grade_color}; font-family: monospace;">{report.security_grade}</div>
          <div style="color: #A8B0C8; font-size: 11px;">Risk Score: {report.risk_score}/100</div>
        </div>
        <div style="text-align: center; border-right: 1px solid #1F294D; padding: 10px;">
          <div style="color: #f87171; font-size: 12px; margin-bottom: 4px;">Critical Risks</div>
          <div style="font-size: 32px; font-weight: 800; color: #f87171; font-family: monospace;">{crit_count}</div>
          <div style="color: #A8B0C8; font-size: 11px;">Immediate action</div>
        </div>
        <div style="text-align: center; border-right: 1px solid #1F294D; padding: 10px;">
          <div style="color: #fb923c; font-size: 12px; margin-bottom: 4px;">High Risks</div>
          <div style="font-size: 32px; font-weight: 800; color: #fb923c; font-family: monospace;">{high_count}</div>
          <div style="color: #A8B0C8; font-size: 11px;">Priority fixes</div>
        </div>
        <div style="text-align: center; padding: 10px;">
          <div style="color: #00BFFF; font-size: 12px; margin-bottom: 4px;">Total Findings</div>
          <div style="font-size: 32px; font-weight: 800; color: #FFFFFF; font-family: monospace;">{report.total_findings}</div>
          <div style="color: #A8B0C8; font-size: 11px;">{report.files_scanned} files inspected ({report.scan_duration_ms}ms)</div>
        </div>
      </div>
    </div>

    <!-- Posture Summary -->
    <div class="card" style="border-left: 4px solid #3478FF;">
      <div style="font-size: 13px; font-weight: 700; color: #3478FF; text-transform: uppercase; margin-bottom: 6px;">Executive Assessment</div>
      <div style="color: #E2E8F0; font-size: 14px; line-height: 1.6;">{report.summary}</div>
    </div>

    <!-- Findings Section -->
    <div style="margin-top: 32px;">
      <h2 style="font-size: 18px; font-weight: 700; margin-bottom: 16px;">Detailed Vulnerability Findings ({len(report.findings)})</h2>
      {findings_html}
    </div>

    <!-- Footer -->
    <div style="text-align: center; color: #A8B0C8; font-size: 12px; margin-top: 40px; padding-top: 20px; border-top: 1px solid #1F294D;">
      Generated by PipelineGuard AI · Secure Every Commit. Protect Every Pipeline.
    </div>

  </div>
</body>
</html>"""
    return html


def save_html_report(report: ScanReport, output_path: str) -> Path:
    """Save HTML report to file."""
    p = Path(output_path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    content = generate_html_report(report)
    p.write_text(content, encoding="utf-8")
    return p


def generate_sarif_report(report: ScanReport) -> Dict[str, Any]:
    """Generate SARIF v2.1.0 output for CI/CD integrations."""
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PipelineGuard AI",
                        "version": "1.0.0",
                        "informationUri": "https://pipelineguard.ai",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity in {"CRITICAL", "HIGH"} else "warning",
                        "message": {"text": f.description},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": max(1, f.line)},
                                }
                            }
                        ],
                    }
                    for f in report.findings
                    if not f.suppressed
                ],
            }
        ],
    }


def generate_csv_report(report: ScanReport) -> str:
    """Generate RFC 4180 compliant CSV audit report suitable for SOC2/ISO 27001 evidence."""
    import csv
    import io

    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)

    # Header
    writer.writerow([
        "Rule ID",
        "Severity",
        "Category",
        "Module",
        "File",
        "Line",
        "Description",
        "Matched Snippet (Sanitized)",
        "CVE Identifier",
        "Fixed Version",
        "Suppressed",
        "Suppression Justification",
        "Remediation Guidance",
        "Scan Timestamp",
        "Scan Target",
    ])

    for f in report.findings:
        writer.writerow([
            f.rule_id,
            f.severity,
            f.category,
            f.module,
            f.file,
            f.line,
            f.description,
            f.match,
            f.cve or "",
            f.fixed_version or "",
            "YES" if f.suppressed else "NO",
            f.suppression_reason or "",
            f.remediation,
            report.timestamp,
            report.repo_root,
        ])

    return output.getvalue()


def generate_json_report(report: ScanReport, indent: int = 2) -> str:
    """Generate formatted JSON report."""
    return json.dumps(report.to_dict(), indent=indent)


def generate_markdown_report(report: ScanReport) -> str:
    """Generate GitHub Flavored Markdown (GFM) executive audit report."""
    crit_count = report.critical
    high_count = report.high
    med_count = report.medium
    low_count = report.low

    status_badge = "⛔ **COMMIT BLOCKED**" if report.blocked else "✅ **COMMIT ALLOWED (PASSED)**"

    lines = [
        f"# 🛡️ PipelineGuard AI — Security Audit Report",
        f"",
        f"**Target:** `{report.repo_root}` | **Mode:** `{report.scan_type}` | **Timestamp:** `{report.timestamp}`",
        f"",
        f"## 📊 Executive Posture",
        f"",
        f"| Verdict | Security Grade | Risk Score | Files Scanned | Duration |",
        f"| :--- | :---: | :---: | :---: | :---: |",
        f"| {status_badge} | **{report.security_grade}** | **{report.risk_score} / 100** | {report.files_scanned} | {report.scan_duration_ms}ms |",
        f"",
        f"### Finding Counts by Severity",
        f"- 🔴 **Critical:** {crit_count}",
        f"- 🟠 **High:** {high_count}",
        f"- 🟡 **Medium:** {med_count}",
        f"- 🔵 **Low:** {low_count}",
        f"- ⚪ **Total Active Findings:** {report.total_findings}",
        f"",
        f"### Executive Summary",
        f"> {report.summary}",
        f"",
        f"---",
        f"",
        f"## 🔍 Detailed Vulnerability Findings ({len(report.findings)})",
        f"",
    ]

    if not report.findings:
        lines.append("🎉 *No security vulnerabilities detected. Repository is clean.*")
    else:
        for idx, f in enumerate(report.findings, 1):
            sev_emoji = "🔴" if f.severity == "CRITICAL" else ("🟠" if f.severity == "HIGH" else ("🟡" if f.severity == "MEDIUM" else "🔵"))
            supp_badge = " *(SUPPRESSED)*" if f.suppressed else ""
            cve_badge = f" `[{f.cve}]`" if f.cve else ""

            lines.append(f"### {idx}. {sev_emoji} [{f.severity}] {f.description}{cve_badge}{supp_badge}")
            lines.append(f"- **Rule ID:** `{f.rule_id}` ({f.category})")
            lines.append(f"- **Location:** `{f.file}:{f.line}`")
            if f.match:
                lines.append(f"- **Matched Evidence:** `{f.match}`")
            if f.fixed_version:
                lines.append(f"- **Fixed in Version:** `{f.fixed_version}`")
            lines.append(f"- **Recommended Fix:** {f.remediation}")
            if f.suppressed and f.suppression_reason:
                lines.append(f"- **Suppression Audit Note:** _{f.suppression_reason}_")
            lines.append("")

    lines.extend([
        "---",
        "*Report generated automatically by [PipelineGuard AI](https://pipelineguard.ai). Secure Every Commit. Protect Every Pipeline.*",
    ])

    return "\n".join(lines)


def save_report_file(report: ScanReport, output_path: str, format_name: str = "html") -> Path:
    """Save scan report in requested format: html, sarif, csv, json, or markdown."""
    p = Path(output_path).resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    fmt = format_name.lower().strip(".")

    if fmt == "html":
        content = generate_html_report(report)
    elif fmt in {"sarif", "sarif-json"}:
        content = json.dumps(generate_sarif_report(report), indent=2)
    elif fmt == "csv":
        content = generate_csv_report(report)
    elif fmt in {"json", "raw"}:
        content = generate_json_report(report)
    elif fmt in {"md", "markdown"}:
        content = generate_markdown_report(report)
    else:
        # Fallback to HTML
        content = generate_html_report(report)

    p.write_text(content, encoding="utf-8")
    return p
