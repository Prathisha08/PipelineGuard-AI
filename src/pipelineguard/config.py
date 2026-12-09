"""
PipelineGuard AI - Configuration Management
Handles .pipelineguard.yml / pipelineguard.json config files and global settings.
"""

import os
from pathlib import Path
from typing import Dict, Any, List, Optional
import yaml
import json


DEFAULT_CONFIG: Dict[str, Any] = {
    "version": "1.0",
    "blocking": {
        "fail_on": "HIGH",           # CRITICAL, HIGH, MEDIUM, LOW
        "allow_override": True,      # Can developers override locally with reason?
    },
    "scanners": {
        "secrets": {"enabled": True},
        "malicious_code": {"enabled": True},
        "dependencies": {"enabled": True, "check_osv": True},
        "cicd": {"enabled": True},
        "breaking_changes": {"enabled": True},
        "alerts": {"deduplicate": True, "group": True},
    },
    "ignore": {
        "paths": [
            "node_modules",
            ".git",
            "venv",
            ".venv",
            "__pycache__",
            "*.min.js",
            "*.min.css",
            "*.lock",
            "dist",
            "build",
            ".pytest_cache",
        ],
        "rules": [],                 # rule_ids to ignore
        "allowlist": [],             # list of {fingerprint, justification, author, expires}
    },
    "cloud": {
        "enabled": False,
        "endpoint": "http://localhost:8765",
        "api_key": None,
        "repo_id": None,
    },
    "ai": {
        "enabled": True,
        "provider": "local",         # "local", "gemini", "openai"
    }
}


def find_config_file(start_path: Path) -> Optional[Path]:
    """Search upwards for .pipelineguard.yml or .pipelineguard.json."""
    current = start_path.resolve()
    for parent in [current] + list(current.parents):
        for candidate in [".pipelineguard.yml", ".pipelineguard.yaml", "pipelineguard.config.json"]:
            path = parent / candidate
            if path.is_file():
                return path
    return None


def load_config(repo_root: Optional[str] = None) -> Dict[str, Any]:
    """Load configuration merged with defaults."""
    config = dict(DEFAULT_CONFIG)
    root = Path(repo_root) if repo_root else Path.cwd()
    cfg_file = find_config_file(root)

    if cfg_file and cfg_file.exists():
        try:
            if cfg_file.suffix in {".yml", ".yaml"}:
                user_cfg = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
            else:
                user_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))

            # Deep merge top-level keys
            for k, v in user_cfg.items():
                if isinstance(v, dict) and isinstance(config.get(k), dict):
                    config[k].update(v)
                else:
                    config[k] = v
        except Exception as e:
            # Fall back to default on parse error
            pass

    return config


def save_default_config(target_dir: Path) -> Path:
    """Create a standard .pipelineguard.yml in target_dir."""
    cfg_path = target_dir / ".pipelineguard.yml"
    content = """# PipelineGuard AI Configuration
version: "1.0"

# Commit blocking policy
blocking:
  fail_on: "HIGH"            # Block commits on CRITICAL or HIGH findings
  allow_override: true       # Allow developers to override with explicit justification

# Enabled security engines
scanners:
  secrets:
    enabled: true
  malicious_code:
    enabled: true
  dependencies:
    enabled: true
    check_osv: true          # Query Google OSV Vulnerability Database
  cicd:
    enabled: true
  breaking_changes:
    enabled: true
  alerts:
    deduplicate: true
    group: true

# Ignored paths and suppressed findings
ignore:
  paths:
    - "node_modules/**"
    - "venv/**"
    - ".venv/**"
    - "dist/**"
    - "build/**"
    - "tests/fixtures/**"
  rules: []
  allowlist:
    # Example suppressed finding:
    # - fingerprint: "abc12345"
    #   justification: "Test credential in unit test"
    #   author: "developer@company.com"

# Optional Cloud & AI Sync
cloud:
  enabled: false
  endpoint: "http://localhost:8765"
"""
    cfg_path.write_text(content, encoding="utf-8")
    return cfg_path
