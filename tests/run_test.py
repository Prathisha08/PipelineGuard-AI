import sys
sys.path.insert(0, 'src')
from scanner.orchestrator import run_full_scan, save_report_json
from pathlib import Path

files = ['tests/samples/bad_code.py', 'tests/samples/bad_workflow.yml']
report = run_full_scan(files=files)

print('=== PIPELINEGUARD AI SCAN RESULTS ===')
print('Findings: ' + str(report.total_findings))
print('Critical: ' + str(report.critical))
print('High:     ' + str(report.high))
print('Medium:   ' + str(report.medium))
print('Low:      ' + str(report.low))
print('Blocked:  ' + str(report.blocked))
print()

for f in report.findings:
    sev = f['severity']
    rid = f['rule_id']
    desc = f['description']
    fil = f['file']
    line = f['line']
    print('[' + sev + '] ' + rid + ' - ' + desc)
    print('  File: ' + fil + ':' + str(line))
    print()

# Save JSON report
Path('reports').mkdir(exist_ok=True)
save_report_json(report, 'reports/latest.json')
print('JSON report saved to reports/latest.json')
