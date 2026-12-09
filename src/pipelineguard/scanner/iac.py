"""
PipelineGuard AI - Module: Infrastructure as Code & Configuration Scanner (IaC)
Analyzes Dockerfiles, Docker Compose, Kubernetes manifests, Terraform (.tf),
and system configuration files (.env, .ini, .yaml, .json, config.py).
Covers Categories J (DOCKER), K (K8S), L (IAC), and N (CONFIG).
"""

import re
from pathlib import Path
from typing import List, Tuple, Dict, Any, Optional
from .models import Finding


# ─── IaC & Configuration Rules ────────────────────────────────────────────────
# Format: (rule_id, severity, category, name, description, regex, remediation, remediation_status)

IAC_RULES = [
    # ─── J. Docker and Container Security (DOCKER-001 to DOCKER-012) ───────────
    (
        "DOCKER-001", "HIGH", "Container Security",
        "Container Running as Root",
        "Container explicitly configured to run as root user or omitting non-root USER instruction",
        r"(?i)^\s*USER\s+root\b",
        "Add a non-privileged user (e.g. `RUN adduser -D appuser && USER appuser`) before runtime commands.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-002", "CRITICAL", "Container Security",
        "Privileged Container",
        "Container runs with privileged mode enabled, bypassing container isolation",
        r"(?i)\bprivileged\s*:\s*true\b",
        "Disable privileged mode (`privileged: false`) to prevent host kernel compromises.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-003", "CRITICAL", "Container Security",
        "Hardcoded Secret in Dockerfile",
        "Sensitive secret or API key hardcoded in Docker ENV or ARG instruction",
        r"(?i)^\s*(?:ENV|ARG)\s+[A-Za-z0-9_]*(?:SECRET|PASSWORD|TOKEN|KEY|PASS)\s*=\s*['\"][^'\"]+['\"]",
        "Use Docker build secrets (`docker build --secret`) or runtime environment variables instead of baking secrets into image layers.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-004", "HIGH", "Container Security",
        "Vulnerable Base Image",
        "Base image references known outdated or vulnerable operating system release",
        r"(?i)^\s*FROM\s+(?:alpine:3\.[0-9]\b|ubuntu:1[468]\.04|node:[0-9]\b|python:2\.[0-9])",
        "Update base image to a modern supported release (e.g., `alpine:3.20`, `python:3.12-slim`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-005", "MEDIUM", "Container Security",
        "Unpinned Base Image Tag",
        "Base image uses mutable ':latest' tag instead of specific version or digest",
        r"(?i)^\s*FROM\s+[a-zA-Z0-9_\-\./]+:latest\b|^\s*FROM\s+[a-zA-Z0-9_\-]+(?:\s+AS\s+\w+)?$",
        "Pin base images to an immutable tag or digest (e.g. `python:3.12-slim@sha256:...`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-006", "CRITICAL", "Container Security",
        "Docker Socket Mount",
        "Host Docker socket mounted inside container, allowing container escape",
        r"(?i)/var/run/docker\.sock\s*:\s*/var/run/docker\.sock",
        "Do not mount `/var/run/docker.sock` in unprivileged containers. Use container management APIs or Kaniko.",
        "APPROVAL_REQUIRED",
    ),
    (
        "DOCKER-007", "HIGH", "Container Security",
        "Excessive Container Capabilities",
        "Container granted dangerous Linux capabilities (SYS_ADMIN or ALL)",
        r"(?i)cap_add\s*:\s*\[?[^\]]*(?:ALL|SYS_ADMIN|NET_ADMIN)\b",
        "Drop all capabilities by default (`cap_drop: ['ALL']`) and add only specific required capabilities.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-008", "MEDIUM", "Container Security",
        "Writable Root Filesystem",
        "Container root filesystem is writable, allowing malicious persistence",
        r"(?i)read_only\s*:\s*false\b",
        "Set `read_only: true` and mount specific ephemeral directories (e.g. `/tmp`) as tmpfs.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-009", "HIGH", "Container Security",
        "Insecure Container Port Exposure",
        "Insecure management port exposed in Dockerfile (SSH, Telnet, FTP)",
        r"(?i)^\s*EXPOSE\s+(?:22|23|21)\b",
        "Do not run SSH or Telnet inside containers. Use `docker exec` or kubectl for operational access.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-010", "LOW", "Container Security",
        "Missing Container Healthcheck",
        "Dockerfile omits HEALTHCHECK instruction",
        r"(?i)HEALTHCHECK\s+NONE",
        "Define an explicit `HEALTHCHECK` instruction to verify container readiness.",
        "SAFE_AUTO_FIX",
    ),
    (
        "DOCKER-011", "HIGH", "Container Security",
        "Sensitive Data in Docker Image Layer",
        "Sensitive file copied into image layer during build",
        r"(?i)^\s*COPY\s+[^ \n]*(?:\.env|id_rsa|credentials\.json|\.pem)\b",
        "Do not COPY credentials into image layers. Inject configuration at container runtime.",
        "APPROVAL_REQUIRED",
    ),
    (
        "DOCKER-012", "HIGH", "Container Security",
        "Host Network Mode Enabled",
        "Container shares host network namespace, bypassing network isolation",
        r"(?i)\bnetwork_mode\s*:\s*['\"]?host['\"]?",
        "Use isolated bridge or overlay networks instead of host networking.",
        "SAFE_AUTO_FIX",
    ),

    # ─── K. Kubernetes Security (K8S-001 to K8S-012) ───────────────────────────
    (
        "K8S-001", "CRITICAL", "Kubernetes Security",
        "Privileged Pod Execution",
        "Pod or container configured with privileged access (`privileged: true`)",
        r"(?i)\bprivileged\s*:\s*true\b",
        "Set `securityContext.privileged: false` to maintain container boundary isolation.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-002", "HIGH", "Kubernetes Security",
        "Container Running as Root",
        "Kubernetes container allowed to run as root (`runAsNonRoot: false` or `runAsUser: 0`)",
        r"(?i)\brunAsNonRoot\s*:\s*false\b|\brunAsUser\s*:\s*0\b",
        "Set `securityContext.runAsNonRoot: true` and configure a non-zero `runAsUser`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-003", "HIGH", "Kubernetes Security",
        "HostPath Volume Mount",
        "Pod mounts host filesystem path directly, exposing host files to the container",
        r"(?i)\bhostPath\s*:\s*\n\s*path\s*:",
        "Use persistent volume claims (PVCs) or ConfigMaps instead of hostPath mounts.",
        "APPROVAL_REQUIRED",
    ),
    (
        "K8S-004", "HIGH", "Kubernetes Security",
        "Host Namespace Enabled",
        "Pod shares host network, PID, or IPC namespace",
        r"(?i)\b(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b",
        "Set `hostNetwork: false`, `hostPID: false`, and `hostIPC: false`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-005", "HIGH", "Kubernetes Security",
        "Excessive RBAC Role Binding",
        "ClusterRole cluster-admin bound to non-system service account",
        r"(?i)roleRef\s*:\s*[^}]*name\s*:\s*cluster-admin\b",
        "Follow least-privilege RBAC. Bind granular Role instead of cluster-admin.",
        "APPROVAL_REQUIRED",
    ),
    (
        "K8S-006", "HIGH", "Kubernetes Security",
        "Wildcard RBAC Permissions",
        "RBAC policy grants wildcard access to all resources or verbs",
        r"(?i)resources\s*:\s*\[\s*['\"]\*['\"]\s*\]|verbs\s*:\s*\[\s*['\"]\*['\"]\s*\]",
        "Explicitly list only the specific resources and verbs required by the service account.",
        "APPROVAL_REQUIRED",
    ),
    (
        "K8S-007", "MEDIUM", "Kubernetes Security",
        "Missing Resource Limits",
        "Container spec omits CPU or memory resource limits, risking node starvation",
        r"(?i)containers\s*:\s*\n\s*-\s*name\s*:\s*\w+\s*\n\s*(?!.*(?:limits\s*:|resources\s*:))",
        "Specify `resources.limits.cpu` and `resources.limits.memory` for all containers.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-008", "MEDIUM", "Kubernetes Security",
        "Missing Network Policy",
        "Namespace allows unrestricted ingress and egress traffic by default",
        r"(?i)kind\s*:\s*NetworkPolicy\s*\n\s*metadata\s*:[^}]*ingress\s*:\s*\[\s*\{\s*\}\s*\]",
        "Apply default-deny NetworkPolicies and explicitly whitelist required inter-service communication.",
        "APPROVAL_REQUIRED",
    ),
    (
        "K8S-009", "HIGH", "Kubernetes Security",
        "Insecure Plaintext Secret in ConfigMap",
        "Sensitive secret or credential stored in unencrypted ConfigMap",
        r"(?i)kind\s*:\s*ConfigMap\s*\n[^}]*(?:password|secret|api_key|token)\s*:\s*['\"][^'\"]+['\"]",
        "Store sensitive credentials in Kubernetes Secrets or external secret managers (HashiCorp Vault, AWS Secrets Manager).",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-010", "HIGH", "Kubernetes Security",
        "Privilege Escalation Allowed",
        "Container allowed to gain more privileges than its parent process",
        r"(?i)\ballowPrivilegeEscalation\s*:\s*true\b",
        "Set `securityContext.allowPrivilegeEscalation: false`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-011", "MEDIUM", "Kubernetes Security",
        "Missing Security Context",
        "Pod or container omits `securityContext` specification",
        r"(?i)containers\s*:\s*\n\s*-\s*name\s*:[^}]*(?!securityContext)",
        "Define a restrictive `securityContext` on all pods and containers.",
        "SAFE_AUTO_FIX",
    ),
    (
        "K8S-012", "MEDIUM", "Kubernetes Security",
        "Unrestricted Ingress Configuration",
        "Ingress resource without TLS termination or enforcing HTTP only",
        r"(?i)kind\s*:\s*Ingress\s*\n\s*metadata\s*:[^}]*(?!tls\s*:)",
        "Configure TLS termination on all Ingress resources to encrypt traffic in transit.",
        "SAFE_AUTO_FIX",
    ),

    # ─── L. Terraform & Infrastructure-as-Code (IAC-001 to IAC-012) ───────────
    (
        "IAC-001", "CRITICAL", "Cloud Infrastructure",
        "Publicly Accessible Storage Bucket",
        "Storage bucket configured with public read or write permissions",
        r'(?i)\bacl\s*=\s*["\']public-(?:read|read-write)["\']',
        "Set storage bucket ACL to `private` and enable public access block configurations.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-002", "CRITICAL", "Cloud Infrastructure",
        "Open Security Group to Public Internet",
        "Security group ingress rule allows open traffic from 0.0.0.0/0 on all ports",
        r'(?i)cidr_blocks\s*=\s*\[\s*["\']0\.0\.0\.0/0["\']\s*\]',
        "Restrict security group ingress CIDRs to specific authorized IP ranges or VPC blocks.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-003", "HIGH", "Cloud Infrastructure",
        "Overly Permissive IAM Policy",
        "IAM policy grants wildcard actions (*) on wildcard resources (*)",
        r'(?i)"Action"\s*:\s*"\*"\s*,\s*"Resource"\s*:\s*"\*"',
        "Apply the principle of least privilege: explicitly enumerate required IAM actions and target resource ARNs.",
        "APPROVAL_REQUIRED",
    ),
    (
        "IAC-004", "CRITICAL", "Cloud Infrastructure",
        "Hardcoded Cloud Credentials in Terraform",
        "Cloud provider credentials hardcoded in provider or module block",
        r'(?i)(?:access_key|secret_key)\s*=\s*["\'][A-Za-z0-9+/=]{16,}["\']',
        "Use environment variables (e.g. `AWS_ACCESS_KEY_ID`), IAM instance profiles, or OIDC federation.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-005", "HIGH", "Cloud Infrastructure",
        "Unencrypted EBS Storage Volume",
        "Block storage volume configured with encryption disabled",
        r'(?i)\bencrypted\s*=\s*false\b',
        "Enable encryption at rest: set `encrypted = true`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-006", "HIGH", "Cloud Infrastructure",
        "Missing Storage Encryption at Rest",
        "S3 bucket resource without default server-side encryption block",
        r'(?i)resource\s+["\']aws_s3_bucket["\'][^}]*(?!server_side_encryption_configuration)',
        "Configure default server-side encryption (`aws_s3_bucket_server_side_encryption_configuration`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-007", "CRITICAL", "Cloud Infrastructure",
        "Publicly Exposed Database Instance",
        "Database instance configured with public accessibility enabled",
        r'(?i)\bpublicly_accessible\s*=\s*true\b',
        "Set `publicly_accessible = false` and place databases within private isolated subnets.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-008", "MEDIUM", "Cloud Infrastructure",
        "Insecure Network Configuration",
        "VPC peering or route table directs all traffic through non-inspected gateways",
        r'(?i)destination_cidr_block\s*=\s*["\']0\.0\.0\.0/0["\']\s*\n\s*gateway_id',
        "Route internet traffic through inspected NAT gateways and firewalls.",
        "APPROVAL_REQUIRED",
    ),
    (
        "IAC-009", "MEDIUM", "Cloud Infrastructure",
        "Missing CloudTrail Audit Logging",
        "CloudTrail or logging configuration disabled",
        r'(?i)\benable_logging\s*=\s*false\b|\benable_log_file_validation\s*=\s*false\b',
        "Set `enable_logging = true` and `enable_log_file_validation = true`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-010", "HIGH", "Cloud Infrastructure",
        "Insecure Terraform State Storage",
        "Terraform backend configured with local state or unencrypted remote state",
        r'(?i)backend\s+["\']local["\']',
        "Use remote encrypted state backends (e.g. S3 with KMS and DynamoDB locking).",
        "APPROVAL_REQUIRED",
    ),
    (
        "IAC-011", "MEDIUM", "Cloud Infrastructure",
        "Unencrypted Load Balancer Listener",
        "Load balancer configured with HTTP listener without redirecting to HTTPS",
        r'(?i)protocol\s*=\s*["\']HTTP["\']\s*\n\s*(?!.*(?:redirect|HTTPS))',
        "Configure an HTTP-to-HTTPS redirect action on port 80 listeners.",
        "SAFE_AUTO_FIX",
    ),
    (
        "IAC-012", "LOW", "Cloud Infrastructure",
        "Missing Backup Configuration",
        "RDS or database retention period set to zero, disabling automated backups",
        r'(?i)\bbackup_retention_period\s*=\s*0\b',
        "Set `backup_retention_period` to at least 7 days.",
        "SAFE_AUTO_FIX",
    ),

    # ─── N. Configuration & Information Disclosure (CONFIG-001 to CONFIG-012) ──
    (
        "CONFIG-001", "HIGH", "Configuration",
        "Debug Mode Enabled in Production",
        "Application debug mode enabled, exposing detailed stack traces and debugging consoles",
        r"(?i)\b(?:DEBUG\s*=\s*True|debug\s*=\s*True|['\"]debug['\"]\s*:\s*true)\b",
        "Set `DEBUG = False` or load dynamically via `os.getenv('DEBUG', 'False').lower() == 'true'`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-002", "MEDIUM", "Configuration",
        "Detailed Error Messages Exposed",
        "Framework configured to display full error tracebacks to clients",
        r"(?i)\b(?:display_errors\s*=\s*On|show_exceptions\s*=\s*True|include_stack_trace\s*=\s*True)\b",
        "Disable detailed error displays in production and log tracebacks to a secure internal logging service.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-003", "MEDIUM", "Configuration",
        "Directory Listing Enabled",
        "Web server configuration permits directory browsing",
        r"(?i)\b(?:Options\s+\+Indexes|autoindex\s+on;)\b",
        "Disable directory indexing: set `Options -Indexes` in Apache or `autoindex off;` in Nginx.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-004", "HIGH", "Configuration",
        "Default Credentials Configured",
        "Default administrative username and password combination found in configuration",
        r"(?i)(?:username|user)\s*[:=]\s*['\"]admin['\"]\s*,\s*(?:password|pass)\s*[:=]\s*['\"](?:admin|password|123456)['\"]",
        "Change default credentials before deployment and enforce strong, randomly generated passwords.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-005", "MEDIUM", "Configuration",
        "Insecure HTTP URL in Configuration",
        "Plaintext HTTP protocol used for sensitive API or service endpoints",
        r'(?i)["\']http://(?:api\.|auth\.|login\.|payment\.|secure\.)[a-zA-Z0-9.-]+',
        "Use encrypted HTTPS endpoints (`https://`) to secure communications in transit.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-006", "MEDIUM", "Configuration",
        "Missing Security Headers Configuration",
        "Security header directives missing from web server configuration",
        r"(?i)\b(?:X-Content-Type-Options|X-Frame-Options|Strict-Transport-Security)\s*:\s*['\"]?None['\"]?",
        "Configure standard HTTP security headers: `X-Content-Type-Options: nosniff` and `HSTS`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-007", "MEDIUM", "Configuration",
        "Insecure Cookie Settings",
        "Cookie configured with Secure or HttpOnly flags disabled",
        r"(?i)\b(?:secure\s*=\s*False|httponly\s*=\s*False|cookie_secure\s*=\s*False)\b",
        "Set `secure=True`, `httponly=True`, and `samesite='lax'` on all sensitive cookies.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-008", "MEDIUM", "Configuration",
        "Missing HTTPS Enforcement",
        "Web server allows plain HTTP connections without redirection to HTTPS",
        r"(?i)\b(?:listen\s+80;(?!\s*return\s+301\s+https)|ssl_required\s*=\s*False)\b",
        "Enforce HTTPS redirection: configure 301 redirect from HTTP (port 80) to HTTPS (port 443).",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-009", "HIGH", "Configuration",
        "Sensitive Data in Logs",
        "Sensitive tokens or credentials logged into standard log output",
        r"(?i)logging\.(?:info|debug|warning|error)\s*\([^)]*(?:api_key|password|secret_token|card_number)\b",
        "Redact sensitive fields before writing data to application logs.",
        "APPROVAL_REQUIRED",
    ),
    (
        "CONFIG-010", "LOW", "Configuration",
        "Unnecessary Services Enabled",
        "Development or diagnostic service enabled in production config",
        r"(?i)\b(?:enable_profiler\s*=\s*True|swagger_ui_enabled\s*=\s*True|debug_toolbar\b)",
        "Disable development profilers, diagnostic toolbars, and unauthenticated API docs in production.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-011", "MEDIUM", "Configuration",
        "Overly Permissive File Permissions in Configuration",
        "Configuration specifies world-writable umask or file mode",
        r"(?i)\bumask\s*[:=]\s*0\b|\bfile_mode\s*[:=]\s*0777\b",
        "Use restrictive umask (e.g. `027` or `077`) to prevent world-writable file creation.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CONFIG-012", "HIGH", "Configuration",
        "Exposed Configuration File",
        "Sensitive configuration files placed in accessible web root",
        r"(?i)\.(?:htaccess|web\.config|\.env\.backup|\.gitconfig)\b",
        "Ensure server blocks direct public requests for dotfiles and configuration backups.",
        "APPROVAL_REQUIRED",
    ),
]


def scan_iac_content(content: str, file_path: str, is_diff: bool = False) -> List[Finding]:
    """Scan Infrastructure as Code and configuration content for misconfigurations."""
    findings: List[Finding] = []
    lines = content.splitlines()
    norm_name = Path(file_path).name.lower()
    is_docker = "dockerfile" in norm_name or "docker-compose" in norm_name
    is_k8s = norm_name.endswith((".yaml", ".yml")) and not is_docker
    is_tf = norm_name.endswith((".tf", ".tfvars"))

    for line_idx, raw_line in enumerate(lines, 1):
        line = raw_line
        if is_diff:
            if not line.startswith("+") or line.startswith("+++"):
                continue
            line = line[1:]

        for rule in IAC_RULES:
            rule_id, severity, category, name, desc, pattern, remediation, rem_status = rule

            # Domain filtering to prevent cross-rule duplication across container/K8s/Terraform
            if rule_id.startswith("DOCKER-") and not is_docker:
                continue
            if rule_id.startswith("K8S-") and not is_k8s:
                continue
            if rule_id.startswith("IAC-") and not is_tf:
                continue
            try:
                m = re.search(pattern, line)
                if m:
                    match_snippet = line.strip()
                    if len(match_snippet) > 120:
                        match_snippet = match_snippet[:117] + "..."

                    findings.append(Finding(
                        rule_id=rule_id,
                        severity=severity,
                        category=category,
                        name=name,
                        file=file_path,
                        line=line_idx,
                        match=match_snippet,
                        description=desc,
                        remediation=remediation,
                        module="iac",
                        confidence="HIGH",
                        remediation_status=rem_status,
                        remediation_level=1 if rem_status == "SAFE_AUTO_FIX" else 3,
                        code_snippet=line.strip(),
                    ))
            except Exception:
                continue

    return findings


def scan_iac_file(file_path: Path, repo_root: Optional[Path] = None) -> List[Finding]:
    """Scan a configuration or IaC file on disk."""
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return scan_iac_content(content, rel_path)
    except Exception:
        return []
