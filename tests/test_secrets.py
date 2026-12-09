"""
Unit tests for Module 1: Secret Leakage Detection.
"""

import pytest
from pathlib import Path
from pipelineguard.scanner.secrets import scan_content_for_secrets, mask_secret, shannon_entropy


def test_aws_access_key_detection():
    content = "aws_key = 'AKIAIOSFODNN7EXAMPLE'\n"
    findings = scan_content_for_secrets(content, "test.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-001"
    assert findings[0].severity == "CRITICAL"
    assert "AKIA" in findings[0].match
    assert "*" in findings[0].match  # Must be masked!


def test_github_pat_detection():
    content = "token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'\n"
    findings = scan_content_for_secrets(content, "auth.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-003"
    assert findings[0].severity == "CRITICAL"
    assert findings[0].match.startswith("ghp_")


def test_mask_secret_never_leaks_raw_value():
    raw_secret = "AKIA1234567890EXAMPLE"
    masked = mask_secret(raw_secret)
    assert raw_secret not in masked
    assert "*" in masked
    assert len(masked) == len(raw_secret)


def test_generic_password_entropy():
    # Low entropy/placeholder should be ignored
    low_content = "password = 'example123'\n"
    findings_low = scan_content_for_secrets(low_content, "settings.py")
    # High entropy password should be flagged
    high_content = "password = 'xK9#mQ!9vL@2zP$8'\n"
    findings_high = scan_content_for_secrets(high_content, "settings.py")
    assert len(findings_high) >= 1
