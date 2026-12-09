"""
Unit tests for Module 5: Intelligent Security Alert Management.
"""

from pipelineguard.scanner.models import Finding, calculate_risk_score
from pipelineguard.scanner.alerts import AlertManager


def test_alert_deduplication():
    f1 = Finding(
        rule_id="SEC-001",
        severity="CRITICAL",
        category="Cloud Credential",
        file="app.py",
        line=10,
        match="AKIA****",
        description="AWS key",
        remediation="Rotate",
    )
    # Duplicate with same rule, file, line
    f2 = Finding(
        rule_id="SEC-001",
        severity="CRITICAL",
        category="Cloud Credential",
        file="app.py",
        line=10,
        match="AKIA****",
        description="AWS key",
        remediation="Rotate",
    )

    manager = AlertManager()
    processed = manager.process([f1, f2])
    assert len(processed) == 1


def test_risk_score_and_grading():
    findings = [
        Finding(
            rule_id="SEC-001",
            severity="CRITICAL",
            category="Cloud Credential",
            file="app.py",
            line=10,
            match="AKIA****",
            description="AWS key",
            remediation="Rotate",
        )
    ]
    score, grade = calculate_risk_score(findings)
    assert score > 0
    assert grade in {"A+", "A", "B", "C", "D", "F"}


def test_suppression():
    f = Finding(
        rule_id="SEC-001",
        severity="CRITICAL",
        category="Cloud Credential",
        file="test_auth.py",
        line=5,
        match="AKIA****",
        description="AWS key in test",
        remediation="Rotate",
    )
    manager = AlertManager(allowlist=[{"fingerprint": f.fingerprint, "justification": "Mock key in test"}])
    processed = manager.process([f])
    assert len(processed) == 1
    assert processed[0].suppressed is True
    assert "Mock key" in processed[0].suppression_reason
