"""
PipelineGuard AI - Module 5: Intelligent Security Alert Management
Removes duplicates, groups related findings, contextualizes severity
(e.g., test fixtures vs production code), and manages audited risk suppressions.
"""

from typing import List, Dict, Any, Tuple
from collections import defaultdict
from .models import Finding, SEVERITY_ORDER, calculate_risk_score


TEST_PATH_PATTERNS = [
    "test", "tests", "spec", "specs", "fixture", "fixtures",
    "mock", "mocks", "__tests__", "sample", "samples"
]


def is_test_asset(file_path: str) -> bool:
    """Check if file is part of test suites or test fixtures."""
    norm = file_path.replace("\\", "/").lower()
    parts = norm.split("/")
    return any(p in parts for p in TEST_PATH_PATTERNS) or norm.endswith(("_test.py", "test_.py", ".test.ts", ".spec.ts", ".test.js", ".spec.js"))


class AlertManager:
    """
    Intelligent engine that deduplicates, groups, adjusts contextual severity,
    and applies audited risk suppressions.
    """

    def __init__(self, allowlist: List[Dict[str, Any]] = None):
        # Map of fingerprint -> suppression record {justification, author, expires}
        self.allowlist_map: Dict[str, Dict[str, Any]] = {}
        if allowlist:
            for item in allowlist:
                fp = item.get("fingerprint")
                if fp:
                    self.allowlist_map[fp] = item

    def process(self, raw_findings: List[Finding]) -> List[Finding]:
        """
        Deduplicates raw findings and applies asset contextual adjustments.
        Eliminates redundant alerts from overlapping scanner rules on the same line
        while preserving distinct vulnerabilities across different files, lines, and packages.
        """
        unique_findings: Dict[str, Finding] = {}
        for f in raw_findings:
            norm_file = f.file.replace("\\", "/").lower().strip("./")

            # For dependencies, key by package name
            if f.package_name:
                loc_key = f"{norm_file}:dep:{f.package_name}"
            elif f.line > 0:
                loc_key = f"{norm_file}:{f.line}"
            else:
                loc_key = f"{norm_file}:{f.rule_id}:{f.match}"

            if loc_key not in unique_findings:
                unique_findings[loc_key] = f
            else:
                existing = unique_findings[loc_key]
                sev_f = SEVERITY_ORDER.get(f.severity, 99)
                sev_ext = SEVERITY_ORDER.get(existing.severity, 99)

                # Prioritize:
                # 1. Higher severity (smaller number)
                # 2. SAFE_AUTO_FIX over MANUAL_REQUIRED
                # 3. Dedicated SAST/IaC/Secrets rule over generic MAL
                # 4. Higher confidence (CONFIRMED > HIGH > MEDIUM > LOW)
                score_f = (
                    -sev_f,
                    1 if f.remediation_status == "SAFE_AUTO_FIX" else 0,
                    1 if not f.rule_id.startswith("MAL-") else 0,
                    1 if f.confidence == "CONFIRMED" else 0,
                )
                score_ext = (
                    -sev_ext,
                    1 if existing.remediation_status == "SAFE_AUTO_FIX" else 0,
                    1 if not existing.rule_id.startswith("MAL-") else 0,
                    1 if existing.confidence == "CONFIRMED" else 0,
                )
                if score_f > score_ext:
                    unique_findings[loc_key] = f

        processed: List[Finding] = []

        # 2. Contextual evaluation & suppression check
        for key, finding in unique_findings.items():
            # Check allowlist by fingerprint
            if finding.fingerprint in self.allowlist_map:
                supp_info = self.allowlist_map[finding.fingerprint]
                finding.suppressed = True
                finding.suppression_reason = supp_info.get("justification", "Explicitly accepted risk")

            # Contextual Asset Adjustment:
            if is_test_asset(finding.file):
                finding.evidence = f"[TEST ASSET] {finding.evidence}"
                # Only downgrade if it is an obvious dummy/mock test token
                if finding.rule_id == "SEC-016" and any(d in finding.match.lower() for d in ["mock", "fake", "dummy", "test"]):
                    finding.confidence = "LOW"
                    finding.severity = "LOW"
                    finding.description += " (Mock test credential)"

            processed.append(finding)

        # 3. Sort by severity order (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO)
        processed.sort(key=lambda x: (x.suppressed, SEVERITY_ORDER.get(x.severity, 99)))
        return processed

    def group_findings(self, findings: List[Finding]) -> Dict[str, List[Finding]]:
        """Group findings by category/module for clearer presentation."""
        groups: Dict[str, List[Finding]] = defaultdict(list)
        for f in findings:
            group_key = f"{f.module.upper()}: {f.category}"
            groups[group_key].append(f)
        return dict(groups)
