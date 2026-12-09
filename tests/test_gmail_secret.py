import re
from pipelineguard.scanner.secrets import scan_content_for_secrets

sample = '''
# === Gmail config ===
GMAIL_SENDER = "prathishar23cys@srishakthi.ac.in"
GMAIL_PASSWORD = "kaimqvrthnevvojh"
USERS_FILE = "users.json"
'''

findings = scan_content_for_secrets(sample, "config.py")
print("Found findings:", len(findings))
for f in findings:
    print(f"[{f.severity}] {f.rule_id} {f.description} (match: {f.match})")
