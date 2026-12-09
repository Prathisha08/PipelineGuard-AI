"""
PipelineGuard AI - Report Generation & Export Tests
Verifies HTML, SARIF, CSV, Markdown, and JSON report outputs and API endpoints.
"""

import json
from pathlib import Path
from fastapi.testclient import TestClient

from pipelineguard.scanner.models import Finding, ScanReport
from pipelineguard.scanner.report_generator import (
    generate_html_report,
    generate_sarif_report,
    generate_csv_report,
    generate_json_report,
    generate_markdown_report,
    save_report_file,
)
from pipelineguard.api.app import app

client = TestClient(app)


def create_sample_report() -> ScanReport:
    findings = [
        Finding(
            rule_id="SEC-001",
            severity="CRITICAL",
            category="Secret Leakage",
            module="secrets",
            file="src/config.py",
            line=12,
            match="AKIAIOSFODNN7EXAMPLE",
            description="Exposed AWS Access Key ID",
            remediation="Revoke AWS key immediately in IAM console.",
        ),
        Finding(
            rule_id="DEP-001",
            severity="HIGH",
            category="Dependency Vulnerability",
            module="dependencies",
            file="requirements.txt",
            line=4,
            match="requests==2.20.0",
            description="Vulnerable requests library",
            remediation="Upgrade to requests>=2.31.0",
            cve="CVE-2023-32681",
            fixed_version="2.31.0",
        ),
    ]
    report = ScanReport(
        repo_root="/test/repo",
        scan_type="all",
        total_findings=2,
        critical=1,
        high=1,
        medium=0,
        low=0,
        risk_score=42.5,
        security_grade="C",
        blocked=True,
        findings=findings,
        files_scanned=25,
        scan_duration_ms=85,
        summary="Found 1 critical secret and 1 high vulnerability dependency.",
    )
    return report


def test_html_report_generation():
    report = create_sample_report()
    html = generate_html_report(report)
    assert "<!DOCTYPE html>" in html
    assert "PipelineGuard AI" in html
    assert "SEC-001" in html
    assert "src/config.py" in html
    assert "COMMIT BLOCKED" in html


def test_sarif_report_generation():
    report = create_sample_report()
    sarif = generate_sarif_report(report)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "SEC-001"
    assert results[0]["level"] == "error"


def test_csv_report_generation():
    report = create_sample_report()
    csv_text = generate_csv_report(report)
    assert "Rule ID,Severity,Category" in csv_text
    assert "SEC-001,CRITICAL,Secret Leakage" in csv_text
    assert "CVE-2023-32681" in csv_text


def test_markdown_report_generation():
    report = create_sample_report()
    md = generate_markdown_report(report)
    assert "# 🛡️ PipelineGuard AI — Security Audit Report" in md
    assert "COMMIT BLOCKED" in md
    assert "SEC-001" in md
    assert "CVE-2023-32681" in md


def test_save_report_file(tmp_path: Path):
    report = create_sample_report()
    
    html_file = tmp_path / "report.html"
    save_report_file(report, str(html_file), "html")
    assert html_file.exists()
    assert "PipelineGuard AI" in html_file.read_text(encoding="utf-8")

    csv_file = tmp_path / "report.csv"
    save_report_file(report, str(csv_file), "csv")
    assert csv_file.exists()
    assert "Rule ID" in csv_file.read_text(encoding="utf-8")

    sarif_file = tmp_path / "report.sarif"
    save_report_file(report, str(sarif_file), "sarif")
    assert sarif_file.exists()
    sarif_json = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_json["version"] == "2.1.0"


def test_api_export_scan_endpoints():
    # Sync a scan first to have a record in DB
    report = create_sample_report()
    sync_resp = client.post(
        "/api/scans/sync",
        json={"scan_data": report.to_dict(), "repo_name": "test-repo"},
    )
    assert sync_resp.status_code == 200
    scan_id = sync_resp.json()["scan_id"]

    # Test export HTML
    resp_html = client.get(f"/api/scans/{scan_id}/export?format=html")
    assert resp_html.status_code == 200
    assert "text/html" in resp_html.headers.get("content-type", "")
    assert "PipelineGuard AI" in resp_html.text

    # Test export CSV
    resp_csv = client.get(f"/api/scans/{scan_id}/export?format=csv")
    assert resp_csv.status_code == 200
    assert "text/csv" in resp_csv.headers.get("content-type", "")
    assert "Rule ID" in resp_csv.text

    # Test export SARIF
    resp_sarif = client.get(f"/api/scans/{scan_id}/export?format=sarif")
    assert resp_sarif.status_code == 200
    assert "application/json" in resp_sarif.headers.get("content-type", "")

    # Test export Markdown
    resp_md = client.get(f"/api/scans/{scan_id}/export?format=markdown")
    assert resp_md.status_code == 200
    assert "text/markdown" in resp_md.headers.get("content-type", "")
    assert "# 🛡️ PipelineGuard AI" in resp_md.text

    # Test export latest
    resp_latest = client.get("/api/scans/latest/export?format=html")
    assert resp_latest.status_code == 200
    assert "text/html" in resp_latest.headers.get("content-type", "")
