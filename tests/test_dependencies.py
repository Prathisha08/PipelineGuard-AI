"""
Unit tests for Module 3: Third-Party Dependency Security.
"""

from pathlib import Path
import tempfile
from pipelineguard.scanner.dependencies import (
    scan_requirements_txt,
    scan_package_json,
    is_version_less,
)


def test_version_comparison():
    assert is_version_less("2.28.0", "2.31.0") is True
    assert is_version_less("2.31.0", "2.31.0") is False
    assert is_version_less("3.0.0", "2.31.0") is False


def test_requirements_vulnerability_detection():
    with tempfile.NamedTemporaryFile("w+", suffix="requirements.txt", delete=False) as f:
        f.write("requests==2.28.0\ncolourama==0.1.0\n")
        f.flush()
        f_path = Path(f.name)

    try:
        findings = scan_requirements_txt(f_path, check_online=True)
        # Should detect typosquatting colourama and vulnerable requests
        assert any(f.rule_id == "DEP-001" for f in findings)
        assert any("colourama" in f.match for f in findings)
    finally:
        f_path.unlink(missing_ok=True)


def test_package_json_vulnerability_detection():
    with tempfile.NamedTemporaryFile("w+", suffix="package.json", delete=False) as f:
        f.write('{"dependencies": {"lodash": "4.17.15"}}\n')
        f.flush()
        f_path = Path(f.name)

    try:
        findings = scan_package_json(f_path, check_online=True)
        assert any("lodash" in f.match for f in findings)
        assert any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    finally:
        f_path.unlink(missing_ok=True)
