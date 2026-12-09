"""
Unit tests for Module 4: CI/CD Pipeline Security.
"""

from pipelineguard.scanner.cicd import scan_workflow_content


def test_write_all_permissions_detection():
    content = """
name: CI
on: [push]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde5fd8b2e9e6
"""
    findings = scan_workflow_content(content, ".github/workflows/ci.yml")
    assert any(f.rule_id == "CICD-007" for f in findings)


def test_unpinned_action_detection():
    content = """
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
"""
    findings = scan_workflow_content(content, ".github/workflows/test.yml")
    assert any(f.rule_id == "CICD-008" for f in findings)
    assert any("actions/checkout@main" in f.match for f in findings)


def test_expression_injection_detection():
    content = """
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.issue.title }}
"""
    findings = scan_workflow_content(content, ".github/workflows/comment.yml")
    assert any(f.rule_id == "CICD-004" for f in findings)
