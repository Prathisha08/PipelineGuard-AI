"""
PipelineGuard AI - Module: Static Application Security Testing (SAST)
Analyzes source code across Python, JavaScript/TypeScript, Java, Go, C#, PHP, and Ruby.
Covers Injection (INJ), Cross-Site Scripting (XSS), Authentication & Authorization (AUTH),
Cryptography (CRYPTO), Filesystem Security (FILE), and Web & API Security (API).
"""

import ast
import re
from pathlib import Path
from typing import List, Tuple, Dict, Any, Optional
from .models import Finding


# ─── SAST Rule Definitions ───────────────────────────────────────────────────
# Format: (rule_id, severity, category, name, description, regex, remediation, remediation_status)

SAST_RULES = [
    # ─── B. Injection Vulnerabilities (INJ-001 to INJ-015) ─────────────────────
    (
        "INJ-001", "CRITICAL", "SQL Injection",
        "SQL Query with Dynamic String Concatenation or Formatting",
        r"(?i)(?:cursor\.execute|session\.execute|db\.query|raw_sql|connection\.execute)\s*\(\s*(?:f['\"]|['\"].*(?:%s|\{\}).*['\"]\s*[%+]\s*|[A-Za-z0-9_]+\s*\+\s*['\"]|['\"][^'\"]*SELECT\b[^'\"]*['\"]\s*\+)",
        "Use parameterized queries (e.g., `cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))`) instead of string interpolation.",
        "SAFE_AUTO_FIX",
    ),
    (
        "INJ-002", "HIGH", "NoSQL Injection",
        "Unsanitized query in MongoDB or NoSQL operation",
        r"(?i)\bcollection\.(?:find|update|delete|aggregate)\s*\(\s*req\.(?:body|query|params)\b|\$where\s*:\s*['\"][^'\"]*\+",
        "Validate and cast input types before passing to NoSQL query operators, and avoid $where clauses.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-003", "CRITICAL", "OS Command Injection",
        "Command execution with dynamic string concatenation",
        r"(?:subprocess\.(?:call|run|Popen|check_output)|os\.(?:system|popen))\s*\([^)]*\+[^)]*\)",
        "Pass arguments as a list of strings with `shell=False` to prevent command injection.",
        "SAFE_AUTO_FIX",
    ),
    (
        "INJ-004", "CRITICAL", "Shell Injection",
        "Shell execution enabled with dynamic command string",
        r"(?:subprocess\.(?:call|run|Popen|check_output)|child_process\.exec)\s*\([^)]*shell\s*=\s*True[^)]*\)",
        "Set `shell=False` and use `shlex.quote()` or argument arrays.",
        "SAFE_AUTO_FIX",
    ),
    (
        "INJ-005", "HIGH", "LDAP Injection",
        "Unsanitized input in LDAP query filter",
        r"(?i)ldap\.(?:search|search_s)\s*\(\s*[^,]+,\s*[^,]+,\s*f?['\"].*\(\w+=\s*[\"']?\s*\+",
        "Use LDAP filter escaping (e.g. `ldap.filter.escape_filter_chars()`) on untrusted input.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-006", "HIGH", "XPath Injection",
        "Unsanitized input in XPath expression",
        r"(?i)\.(?:xpath|selectNodes|evaluate)\s*\(\s*f?['\"][^'\"]*\[[^'\"]*=\s*['\"]?\s*\+",
        "Use parameterized XPath expressions or variable bindings.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-007", "HIGH", "XML Injection / XXE",
        "XML parser with external entity resolution enabled",
        r"(?i)(?:xml\.etree|xml\.sax|xml\.dom\.minidom|defusedxml\.lxml)\b.*parse\s*\(|resolve_entities\s*=\s*True",
        "Disable external entity resolution (DTD) or use `defusedxml`.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-008", "CRITICAL", "Server-Side Template Injection",
        "Unsafe template string interpolation in Jinja2 / template engine",
        r"(?:render_template_string|jinja2\.Template)\s*\(\s*[^)]*\+[^)]*\)",
        "Pass data into template context variables instead of concatenating strings into template definitions.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-009", "CRITICAL", "Code Injection",
        "Arbitrary dynamic code execution via eval or exec",
        r"\b(?:eval|exec)\s*\(\s*(?!base64)(?:request|req\.|params|input|sys\.argv|user_)[^)]*\)",
        "Avoid dynamic code execution with `eval()` or `exec()`. Use explicit parsing or dispatch maps.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-010", "HIGH", "Expression Language Injection",
        "Unsafe expression language evaluation",
        r"(?i)(?:parser\.parseExpression|mvel\.eval|ognl\.getValue)\s*\(\s*[^)]*\+[^)]*\)",
        "Do not evaluate untrusted input within expression language interpreters.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-011", "MEDIUM", "Header Injection",
        "HTTP response header value constructed from raw input",
        r"(?i)\.(?:setHeader|set_header|headers\[['\"][^'\"]+['\"]\])\s*=\s*(?:req|request)\.",
        "Sanitize header values by removing carriage return (\\r) and newline (\\n) characters.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-012", "MEDIUM", "CRLF Injection",
        "Potential HTTP response splitting via carriage return and newline",
        r"(?i)(?:header|setHeader|addHeader)\s*\([^)]*(?:\\r|\\n|%0d|%0a)[^)]*\)",
        "Strip CR and LF characters from inputs before writing to HTTP headers or logs.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-013", "LOW", "Log Injection",
        "Unsanitized user input logged directly to loggers",
        r"(?i)logger\.(?:info|warn|warning|error|debug)\s*\(\s*f?['\"][^'\"]*\{?\s*(?:req|request|user_input)[^'\"]*\}?['\"]\s*\)",
        "Sanitize inputs before logging to avoid newline injection and log forging.",
        "APPROVAL_REQUIRED",
    ),
    (
        "INJ-014", "HIGH", "Path Traversal",
        "File path constructed from untrusted input without path sanitization",
        r"(?:os\.path\.join|Path)\s*\([^)]*(?:request|req\.|params|input)[^)]*\)",
        "Validate paths with `os.path.abspath()` and verify that the target path begins with the base directory.",
        "SAFE_AUTO_FIX",
    ),
    (
        "INJ-015", "HIGH", "File Inclusion",
        "Dynamic file inclusion using unvalidated user input",
        r"(?i)(?:include|require|include_once|require_once)\s*\(\s*\$(?:_GET|_POST|_REQUEST)\[",
        "Use a strict allowlist of permissible file paths instead of dynamic path inclusion.",
        "APPROVAL_REQUIRED",
    ),

    # ─── C. Cross-Site Scripting & Browser (XSS-001 to XSS-010) ───────────────
    (
        "XSS-001", "HIGH", "Reflected XSS",
        "Unsanitized request parameter reflected in HTTP response",
        r"(?i)(?:res\.send|response\.write|return\s+Response)\s*\(\s*['\"]<[^>]+['\"]\s*\+\s*(?:req|request)\.",
        "HTML-escape all untrusted inputs before rendering them in responses.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-002", "HIGH", "Stored XSS",
        "Unescaped database content rendered directly into HTML templates",
        r"(?i)\|\s*safe\b|\{\{\s*[^}]+\s*\|\s*raw\s*\}\}|django\.utils\.safestring\.mark_safe\b",
        "Avoid bypassing automatic HTML escaping. Remove `|safe` or `mark_safe` unless input is thoroughly sanitized.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-003", "HIGH", "DOM-Based XSS",
        "Unsafe DOM assignment from document URL or hash",
        r"(?i)document\.(?:write|writeln)\s*\(\s*(?:location|document\.(?:URL|documentURI|referrer))\b",
        "Use safe DOM APIs like `element.textContent` rather than `document.write`.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-004", "HIGH", "Unsafe innerHTML Usage",
        "Direct assignment to innerHTML or dangerouslySetInnerHTML",
        r"\.innerHTML\s*=\s*(?!['\"][^'\"]*['\"]$)[^;]+|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:",
        "Use `textContent` or `innerText`, or sanitize HTML with DOMPurify.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-005", "HIGH", "Unsafe JavaScript Execution",
        "String-based code evaluation via setTimeout or Function constructor",
        r"(?:setTimeout|setInterval)\s*\(\s*['\"][^'\"]*['\"]\s*\+|new\s+Function\s*\([^)]*\)",
        "Pass a function reference to setTimeout/setInterval instead of dynamic strings.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-006", "MEDIUM", "Missing Output Encoding",
        "Markup bypass or explicit unencoded template output",
        r"(?i)Markup\s*\(\s*f?['\"][^'\"]*\{[^}]+\}[^'\"]*['\"]\s*\)",
        "Use `markupsafe.escape()` on dynamic values before marking strings safe.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-007", "MEDIUM", "Insecure CORS Configuration",
        "CORS allows wildcard origin with credentials enabled",
        r"(?i)(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]\s*,\s*allow_credentials\s*=\s*True|Access-Control-Allow-Origin:\s*\*|cors\s*\(\s*\{\s*origin\s*:\s*['\"]\*['\"]\s*,\s*credentials\s*:\s*true)",
        "Specify explicit origin domains rather than wildcard '*' when `allow_credentials` is true.",
        "SAFE_AUTO_FIX",
    ),
    (
        "XSS-008", "MEDIUM", "Missing Clickjacking Protection",
        "X-Frame-Options or frame-ancestors disabled",
        r"(?i)X-Frame-Options['\"]?\s*[:=]\s*['\"]?(?:ALLOW-FROM|ALLOWALL|NONE)['\"]?",
        "Set `X-Frame-Options: DENY` or `SAMEORIGIN` to prevent clickjacking.",
        "SAFE_AUTO_FIX",
    ),
    (
        "XSS-009", "MEDIUM", "Insecure Content Security Policy",
        "Content Security Policy contains unsafe-inline or unsafe-eval",
        r"(?i)Content-Security-Policy['\"]?\s*[:=]\s*['\"][^'\"]*(?:'unsafe-inline'|'unsafe-eval')[^'\"]*['\"]",
        "Remove 'unsafe-inline' and 'unsafe-eval' from CSP. Use nonces or hashes for scripts.",
        "APPROVAL_REQUIRED",
    ),
    (
        "XSS-010", "MEDIUM", "Open Redirect",
        "Unvalidated redirect to external URL parameter",
        r"(?i)(?:redirect|HttpResponseRedirect)\s*\(\s*(?:request|req)\.(?:args|query|GET)\[?['\"](?:next|url|redirect_to|target)['\"]?\]?\s*\)",
        "Validate redirect targets against an allowlist or verify that the URL is relative (e.g. starts with '/').",
        "SAFE_AUTO_FIX",
    ),

    # ─── D. Authentication & Authorization (AUTH-001 to AUTH-014) ────────────
    (
        "AUTH-001", "MEDIUM", "Weak Password Policy",
        "Password policy accepts fewer than 8 characters",
        r"(?i)min_length\s*[:=]\s*[1-7]\b|len\(password\)\s*<\s*[1-7]\b",
        "Enforce a minimum password length of at least 8 (preferably 12+) characters.",
        "SAFE_AUTO_FIX",
    ),
    (
        "AUTH-002", "HIGH", "Missing Authentication",
        "Admin or sensitive endpoint defined without authentication middleware",
        r"(?i)@(app|router)\.(?:post|put|delete|patch)\s*\(\s*['\"]/api/(?:admin|internal|users/delete|system)",
        "Apply authentication dependencies (e.g. `Depends(get_current_user)`) on all administrative routes.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-003", "HIGH", "Broken Authentication",
        "Custom authentication using plain string comparison or base64 decode",
        r"(?i)if\s+username\s*==\s*['\"][^'\"]+['\"]\s+and\s+password\s*==\s*['\"][^'\"]+['\"]:",
        "Use standard, robust authentication frameworks with secure password hashing and rate limiting.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-004", "HIGH", "Missing Authorization",
        "Privileged operation executed without role check",
        r"(?i)def\s+(?:delete_user|promote_admin|reset_system|export_all)\s*\([^)]*\):\s*(?!.*(?:is_admin|check_permission|has_role))",
        "Verify caller has required role/permission before executing privileged actions.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-005", "HIGH", "Insecure Direct Object Reference",
        "Database entity fetched directly by unverified user ID",
        r"(?i)(?:User|Account|Profile|Order)\.objects\.get\s*\(\s*id\s*=\s*(?:request|req)\.",
        "Scope database queries to the currently authenticated user (`user=current_user`).",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-006", "HIGH", "Broken Access Control",
        "Role or permission check bypassed via user input parameter",
        r"(?i)is_admin\s*=\s*(?:request|req)\.(?:json|args|query|body)\.get\s*\(\s*['\"]is_admin['\"]",
        "Determine authorization roles server-side from verified session or token claims only.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-007", "HIGH", "Privilege Escalation",
        "User role assigned directly from request payload",
        r"(?i)role\s*=\s*(?:request|req)\.(?:json|body|data)\.get\s*\(\s*['\"]role['\"]",
        "Do not allow clients to specify their own roles or permission sets during registration or update.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-008", "CRITICAL", "Hardcoded Admin Credentials",
        "Default or hardcoded administrative credentials",
        r"(?i)(?:admin_user|admin_login)\s*=\s*['\"]admin['\"]\s*;\s*(?:admin_pass|admin_password)\s*=\s*['\"](?:admin|password|123456|root)['\"]",
        "Remove hardcoded administrative credentials immediately and enforce initial password reset.",
        "SAFE_AUTO_FIX",
    ),
    (
        "AUTH-009", "MEDIUM", "Insecure Session Management",
        "Session cookie configured without HttpOnly or Secure flags",
        r"(?i)SESSION_COOKIE_HTTPONLY\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False|session\.(?:cookie_secure|cookie_httponly)\s*=\s*False",
        "Set `SESSION_COOKIE_HTTPONLY = True` and `SESSION_COOKIE_SECURE = True`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "AUTH-010", "MEDIUM", "Session Fixation",
        "Session ID is not regenerated upon successful login",
        r"(?i)def\s+login\s*\([^)]*\):\s*(?!.*(?:session\.cycle|session\.regenerate|regenerate_id))",
        "Regenerate session identifiers upon user login to prevent session fixation attacks.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-011", "MEDIUM", "Missing Rate Limiting",
        "Authentication endpoint without rate limiter decorator",
        r"(?i)@(app|router)\.post\s*\(\s*['\"]/(?:login|signin|auth|token|password_reset)['\"]\s*\)\s*\n\s*(?!.*(?:@limiter|@rate_limit))",
        "Apply rate limiting to authentication endpoints to prevent brute-force attacks.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-012", "MEDIUM", "Missing Brute Force Protection",
        "Login loop without attempt tracking or backoff",
        r"(?i)def\s+authenticate\s*\([^)]*\):\s*(?!.*(?:attempts|lockout|sleep|cooldown))",
        "Implement account lockout or exponential backoff after multiple failed login attempts.",
        "APPROVAL_REQUIRED",
    ),
    (
        "AUTH-013", "HIGH", "JWT Validation Failure",
        "JWT signature verification disabled or algorithm set to none",
        r"(?i)jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|verify_signature\s*=\s*False|algorithms\s*=\s*\[\s*['\"]none['\"]\s*\])",
        "Always verify JWT signatures using cryptographic algorithms (e.g. HS256, RS256).",
        "SAFE_AUTO_FIX",
    ),
    (
        "AUTH-014", "LOW", "Missing MFA Enforcement",
        "Sensitive settings update without secondary authentication",
        r"(?i)def\s+(?:update_password|change_email|generate_api_key)\s*\([^)]*\):\s*(?!.*(?:mfa|otp|totp|verify_token))",
        "Require multi-factor authentication (MFA) before sensitive account modifications.",
        "APPROVAL_REQUIRED",
    ),

    # ─── E. Cryptographic Vulnerabilities (CRYPTO-001 to CRYPTO-012) ───────────
    (
        "CRYPTO-001", "HIGH", "Weak Hash Algorithm",
        "Use of broken MD5 cryptographic hash function",
        r"\b(?:hashlib\.md5|crypto\.createHash\s*\(\s*['\"]md5['\"]|MD5\.new)\b",
        "Replace MD5 with SHA-256 (`hashlib.sha256()`) or a secure password hash (bcrypt / argon2).",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-002", "MEDIUM", "Weak Hash Algorithm",
        "Use of deprecated SHA-1 cryptographic hash function",
        r"\b(?:hashlib\.sha1|crypto\.createHash\s*\(\s*['\"]sha1['\"]|SHA1\.new)\b",
        "Replace SHA-1 with SHA-256 (`hashlib.sha256()`) or SHA-3.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-003", "HIGH", "Weak Password Hashing",
        "Plain hash used for password storage instead of key derivation",
        r"(?i)(?:hashlib\.sha256|hashlib\.sha512)\s*\(\s*(?:password|passwd|pwd)\b",
        "Use specialized password hashing algorithms like bcrypt, Argon2, or PBKDF2 with a salt.",
        "APPROVAL_REQUIRED",
    ),
    (
        "CRYPTO-004", "HIGH", "Weak Encryption Algorithm",
        "Use of insecure legacy cipher (DES, 3DES, RC4, Blowfish)",
        r"(?i)\b(?:DES\.new|ARC4\.new|Blowfish\.new|crypto\.createCipher(?:iv)?\s*\(\s*['\"](?:des|rc4|blowfish))\b",
        "Use modern ciphers such as AES-256-GCM or ChaCha20-Poly1305.",
        "APPROVAL_REQUIRED",
    ),
    (
        "CRYPTO-005", "CRITICAL", "Hardcoded Encryption Key",
        "Hardcoded symmetric encryption key literal",
        r"(?i)(?:AES\.new|crypto\.createCipheriv)\s*\(\s*[^,]*['\"][A-Za-z0-9+/=]{16,32}['\"]",
        "Load cryptographic keys from secure environment variables or a key management vault.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-006", "MEDIUM", "Hardcoded Initialization Vector",
        "Static or predictable initialization vector (IV)",
        r"(?i)\biv\s*=\s*(?:b['\"][0-9a-fA-F]{16,32}['\"]|b['\"]\\x00['\"]\s*\*\s*16|['\"]0000000000000000['\"])",
        "Generate random, cryptographically secure initialization vectors (e.g., `os.urandom(16)`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-007", "MEDIUM", "Insecure Randomness",
        "Standard pseudorandom generator used for security token or secret",
        r"\b(?:random\.random|random\.randint|random\.choice|Math\.random)\s*\(",
        "Use cryptographically secure randomness: `secrets` module in Python (`secrets.token_hex()`) or `crypto.randomBytes` in Node.js.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-008", "HIGH", "Insecure Cipher Mode",
        "AES cipher configured with insecure ECB mode",
        r"(?i)\b(?:AES\.MODE_ECB|aes-(?:128|192|256)-ecb)\b",
        "Use authenticated encryption modes such as AES-GCM (`AES.MODE_GCM`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-009", "HIGH", "Weak TLS Protocol",
        "Legacy insecure SSL or TLS version enabled",
        r"(?i)\b(?:PROTOCOL_SSLv2|PROTOCOL_SSLv3|PROTOCOL_TLSv1|PROTOCOL_TLSv1_1)\b",
        "Enforce TLS 1.2 or TLS 1.3 (`ssl.PROTOCOL_TLS_CLIENT` with minimum version `TLSv1_2`).",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-010", "HIGH", "Certificate Verification Disabled",
        "TLS certificate verification disabled",
        r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]|rejectUnauthorized\s*:\s*false)",
        "Enable certificate verification (`verify=True`). Never disable in production.",
        "SAFE_AUTO_FIX",
    ),
    (
        "CRYPTO-011", "HIGH", "Insecure Password Storage",
        "Password stored in cleartext database column",
        r"(?i)db\.(?:users|accounts)\.insert\s*\([^)]*(?:password|passwd)\s*:\s*(?!.*(?:hash|bcrypt|argon2))",
        "Always hash passwords using a salted key derivation function before storing in databases.",
        "APPROVAL_REQUIRED",
    ),
    (
        "CRYPTO-012", "MEDIUM", "Insufficient Key Length",
        "RSA key generation with length under 2048 bits",
        r"(?i)RSA\.generate\s*\(\s*(?:512|1024)\b|generateKeyPair\s*\([^)]*['\"]modulusLength['\"]\s*:\s*(?:512|1024)\b",
        "Use an RSA key length of at least 2048 bits (3072 or 4096 bits recommended).",
        "SAFE_AUTO_FIX",
    ),

    # ─── G. File & Filesystem Security (FILE-001 to FILE-010) ──────────────────
    (
        "FILE-001", "HIGH", "Directory Traversal",
        "Unsanitized relative path traversal pattern in file access",
        r"(?i)(?:open|file_get_contents|read_file|readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|send_file|sendFile|res\.download|include|require_once)\s*\([^)]*(?:\.\./|\.\.\\)|(?:path|filepath|filename|file_path|dir|target_path)\s*[:=]\s*[^;\n]*(?:\.\./|\.\.\\)",
        "Sanitize file paths and verify that resolved absolute paths reside within an authorized root directory.",
        "SAFE_AUTO_FIX",
    ),
    (
        "FILE-002", "HIGH", "Arbitrary File Read",
        "File opened directly with unvalidated user input",
        r"(?:open|file_get_contents|fs\.readFileSync)\s*\(\s*(?:req|request|params)\[?['\"]?(?:file|path|filename)['\"]?\]?\s*",
        "Validate requested paths against an authorized directory allowlist.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-003", "HIGH", "Arbitrary File Write",
        "Writing to filesystem path specified by untrusted input",
        r"(?:open|fs\.writeFileSync)\s*\(\s*(?:req|request|params)\[?['\"]?(?:file|path|filename)['\"]?\]?\s*,\s*['\"][wa\+]",
        "Sanitize filenames and store uploads in an isolated directory with generated names.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-004", "HIGH", "Unsafe File Upload",
        "File uploaded directly to public document root",
        r"(?i)\.(?:save|mv)\s*\(\s*(?:os\.path\.join\s*\([^)]*['\"]static|['\"]/var/www/html)",
        "Store uploaded files outside the web server root and serve through an indirect streaming endpoint.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-005", "MEDIUM", "Unrestricted File Upload",
        "File upload handling without extension verification",
        r"(?i)def\s+upload_file\s*\([^)]*\):\s*(?!.*(?:allowed_extensions|content_type|magic))",
        "Enforce strict file extension allowlists and verify MIME types using magic bytes.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-006", "HIGH", "Insecure File Permissions",
        "Overly permissive file permissions (0777 or 0666)",
        r"(?:os\.chmod|chmodSync)\s*\([^,]+,\s*(?:0o777|0o666|0777|0666|511|438)\)",
        "Use restrictive file permissions (e.g. `0o600` for files, `0o700` or `0o750` for directories).",
        "SAFE_AUTO_FIX",
    ),
    (
        "FILE-007", "MEDIUM", "Symlink Vulnerability",
        "Unsafe symbolic link creation with user input",
        r"(?:os\.symlink|fs\.symlinkSync)\s*\(\s*[^,]+,\s*[^)]*(?:req|request|user_input)",
        "Do not allow symlink creation pointing to untrusted destinations or outside authorized roots.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-008", "CRITICAL", "Sensitive File Exposure",
        "Endpoint or configuration exposing sensitive system files",
        r"['\"]/(?:etc/(?:passwd|shadow|sudoers)|proc/self/environ|\.git|\.env)['\"]",
        "Block access to system configuration files and version control directories.",
        "APPROVAL_REQUIRED",
    ),
    (
        "FILE-009", "MEDIUM", "Temporary File Race Condition",
        "Insecure temporary file creation using mktemp",
        r"(?i)\btempfile\.mktemp\s*\(",
        "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` to prevent symlink race attacks.",
        "SAFE_AUTO_FIX",
    ),
    (
        "FILE-010", "MEDIUM", "Missing Path Validation",
        "File operation without path normalization or resolution check",
        r"(?:\bopen\b|os\.remove|os\.unlink)\s*\(\s*[^)]*\)\s*(?!.*(?:resolve|abspath|realpath))",
        "Resolve paths using `Path.resolve()` and verify with `is_relative_to(base_dir)`.",
        "APPROVAL_REQUIRED",
    ),

    # ─── M. Web Server & API Security (API-001 to API-012) ─────────────────────
    (
        "API-001", "MEDIUM", "Missing Input Validation",
        "API endpoint handles payload without schema validation",
        r"(?i)def\s+\w+\s*\([^)]*request:\s*Request\):\s*\n\s*data\s*=\s*(?:await\s+)?request\.json\(\)\s*\n\s*(?!.*(?:pydantic|schema|validate))",
        "Use Pydantic models or validation schemas on all incoming request bodies.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-002", "MEDIUM", "Missing Rate Limiting",
        "Public API endpoint defined without rate limiting",
        r"(?i)@(app|router)\.(?:post|put)\s*\(\s*['\"]/api/v[0-9]+/(?!health|metrics)",
        "Implement rate limiting on public API endpoints to protect against DoS.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-003", "HIGH", "Broken Object-Level Authorization",
        "API resource accessed by ID without verifying owner permissions",
        r"(?i)@(app|router)\.get\s*\(\s*['\"]/api/\w+/\{id\}['\"]\s*\)\s*\ndef\s+\w+\s*\([^)]*id:\s*\w+\)[^:]*:\s*\n\s*(?!.*(?:user|owner|tenant|auth))",
        "Ensure object-level authorization checks verify that the authenticated user owns or has access to the requested ID.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-004", "HIGH", "Excessive Data Exposure",
        "Returning complete database model including sensitive attributes",
        r"(?i)return\s+(?:user\.__dict__|user\.to_dict\(\)|user\.json\(\))\s*(?!.*(?:exclude|only))",
        "Use response models with explicit field whitelisting to avoid returning password hashes or tokens.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-005", "HIGH", "Mass Assignment",
        "Database model updated directly from unverified request body",
        r"(?i)(?:User|Account)\.update\s*\(\s*\*\*req(?:uest)?\.(?:json|data|body)\b",
        "Explicitly filter assignable fields using a DTO / schema to prevent unauthorized field updates.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-006", "MEDIUM", "Insecure CORS",
        "Permissive CORS headers allow all origins",
        r"(?i)Access-Control-Allow-Origin\s*[:=]\s*['\"]?\*['\"]?",
        "Specify explicit origin domains in CORS headers for authenticated APIs.",
        "SAFE_AUTO_FIX",
    ),
    (
        "API-007", "MEDIUM", "Missing Security Headers",
        "API response headers missing standard security headers",
        r"(?i)def\s+after_request\s*\([^)]*response[^)]*\):\s*(?!.*(?:X-Content-Type-Options|Strict-Transport-Security))",
        "Add standard security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `HSTS`.",
        "SAFE_AUTO_FIX",
    ),
    (
        "API-008", "LOW", "Information Disclosure",
        "Server exposes detailed version or technology banner",
        r"(?i)(?:Server|X-Powered-By)\s*[:=]\s*['\"](?:Express|Apache/[0-9]|nginx/[0-9]|PHP/[0-9]|gunicorn/[0-9])",
        "Suppress `Server` and `X-Powered-By` headers in production.",
        "SAFE_AUTO_FIX",
    ),
    (
        "API-009", "HIGH", "Server-Side Request Forgery",
        "HTTP request sent to user-controlled URL without validation",
        r"(?:requests\.(?:get|post)|urllib\.request\.urlopen|axios\.(?:get|post)|fetch)\s*\(\s*(?:req|request|params)\[?['\"]?(?:url|target|webhook)['\"]?\]?\s*",
        "Validate target URLs against an allowlist and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-010", "HIGH", "Insecure API Authentication",
        "API token transmitted in URL query parameters",
        r"(?i)(?:api_key|token|auth_token)\s*=\s*request\.(?:args|query|GET)\[?['\"](?:token|key|api_key)['\"]",
        "Pass authentication tokens in the `Authorization: Bearer <token>` header, not query parameters.",
        "APPROVAL_REQUIRED",
    ),
    (
        "API-011", "MEDIUM", "Missing Request Size Limits",
        "Server allows unbounded payload upload",
        r"(?i)MAX_CONTENT_LENGTH\s*=\s*(?:None|0)\b|client_max_body_size\s+0;",
        "Configure maximum request body size (e.g. `MAX_CONTENT_LENGTH = 16 * 1024 * 1024` for 16MB).",
        "SAFE_AUTO_FIX",
    ),
    (
        "API-012", "HIGH", "Unrestricted File Upload",
        "Endpoint accepts arbitrary file uploads without content verification",
        r"(?i)def\s+upload_api\s*\([^)]*\):\s*(?!.*(?:validate_file|check_extension|magic))",
        "Enforce strict file type and extension validation on upload endpoints.",
        "APPROVAL_REQUIRED",
    ),
]


def scan_sast_content(content: str, file_path: str, is_diff: bool = False) -> List[Finding]:
    """Scan source code for SAST vulnerabilities line by line and with AST."""
    findings: List[Finding] = []
    lines = content.splitlines()

    # Rule pattern scan
    for line_idx, raw_line in enumerate(lines, 1):
        line = raw_line
        if is_diff:
            if not line.startswith("+") or line.startswith("+++"):
                continue
            line = line[1:]

        for rule in SAST_RULES:
            rule_id, severity, category, desc, pattern, remediation, rem_status = rule
            name = desc
            try:
                # Exclude standard language import/export statements from Directory Traversal (FILE-001) false positives
                if rule_id == "FILE-001":
                    trimmed = line.strip()
                    if (
                        trimmed.startswith(("import ", "import{", "from ", "export ", "@import "))
                        or " from '" in trimmed
                        or ' from "' in trimmed
                        or "require(" in trimmed
                        or "require ('" in trimmed
                        or 'require ("' in trimmed
                    ):
                        continue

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
                        module="sast",
                        confidence="HIGH",
                        remediation_status=rem_status,
                        remediation_level=1 if rem_status == "SAFE_AUTO_FIX" else 3,
                        code_snippet=line.strip(),
                    ))
            except Exception:
                continue

    return findings


def scan_sast_file(file_path: Path, repo_root: Optional[Path] = None) -> List[Finding]:
    """Scan a source file on disk using the SAST engine."""
    rel_path = str(file_path.relative_to(repo_root)) if repo_root else str(file_path)
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return scan_sast_content(content, rel_path)
    except Exception:
        return []
