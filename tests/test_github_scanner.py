"""
Unit tests for GitHub URL Scanner & SSRF Protection.
"""

from pipelineguard.scanner.github_scanner import parse_and_validate_github_url


def test_valid_github_urls():
    valid, owner, repo, err = parse_and_validate_github_url("https://github.com/pallets/flask")
    assert valid is True
    assert owner == "pallets"
    assert repo == "flask"
    assert err is None


def test_ssrf_protection_rejects_internal_ips_and_domains():
    # Loopback
    valid, _, _, err = parse_and_validate_github_url("http://127.0.0.1:8000/evil")
    assert valid is False

    # Cloud metadata
    valid, _, _, err = parse_and_validate_github_url("http://169.254.169.254/latest/meta-data")
    assert valid is False

    # External non-github domain
    valid, _, _, err = parse_and_validate_github_url("https://evil.com/owner/repo")
    assert valid is False
    assert "github.com" in err
