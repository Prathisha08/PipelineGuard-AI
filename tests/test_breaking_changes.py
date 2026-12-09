"""
Unit tests for Module 6: Breaking Change Detection.
"""

from pipelineguard.scanner.breaking_changes import detect_breaking_changes_in_diff, extract_major_version


def test_major_version_extraction():
    assert extract_major_version("2.31.0") == 2
    assert extract_major_version("v3.0.1") == 3
    assert extract_major_version("4") == 4


def test_breaking_diff_detection():
    diff = """--- a/requirements.txt
+++ b/requirements.txt
@@ -1,1 +1,1 @@
-requests==2.31.0
+requests==3.0.0
"""
    findings = detect_breaking_changes_in_diff(diff)
    assert len(findings) == 1
    assert findings[0].rule_id == "BRK-001"
    assert "Major SemVer upgrade" in findings[0].description
    assert findings[0].package_name == "requests"
