import React, { useState, useEffect, useRef } from 'react';
import { 
  X, Shield, AlertTriangle, CheckCircle2, XCircle, Search, 
  Terminal as TerminalIcon, RefreshCw, GitCommit, GitBranch, Layers, FileCode,
  KeyRound, PackageSearch, Workflow, BrainCircuit, ExternalLink, Copy, Check,
  Play, CornerDownLeft, Loader2, Download
} from 'lucide-react';
import { 
  fetchDashboardStats, fetchLatestScan, fetchScanHistory, fetchRepositories,
  fetchSuppressions, createSuppression, triggerLocalScan, executeTerminalCommand,
  DashboardStats, ScanReport, Finding, TerminalOutput
} from '../services/api';

interface DashboardModalProps {
  isOpen: boolean;
  onClose: () => void;
  currentUser?: any;
  onLogout?: () => void;
}

export const DashboardModal: React.FC<DashboardModalProps> = ({ isOpen, onClose, currentUser, onLogout }) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'terminal' | 'findings' | 'dependencies' | 'cicd' | 'suppressions' | 'cli'>('overview');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [latestScan, setLatestScan] = useState<ScanReport | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [repos, setRepos] = useState<any[]>([]);
  const [suppressions, setSuppressions] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [scanning, setScanning] = useState(false);

  // Terminal state
  const [terminalHistory, setTerminalHistory] = useState<Array<{ command: string; stdout: string; stderr: string; returncode: number; duration_ms: number }>>([
    {
      command: "pipelineguard status",
      stdout: "🛡️  PIPELINEGUARD AI STATUS\n   Repository   : C:\\projects\\pipelineguard\n   Git Hook     : 🟢 Active (installed at .git/hooks/pre-commit)\n   Config File  : 🟢 .pipelineguard.yml\n   Last Verdict : ⛔ BLOCKED (Vulnerabilities detected)",
      stderr: "",
      returncode: 0,
      duration_ms: 12,
    }
  ]);
  const [terminalInput, setTerminalInput] = useState('');
  const [terminalExecuting, setTerminalExecuting] = useState(false);
  const terminalBottomRef = useRef<HTMLDivElement | null>(null);

  // Filters for findings
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // New suppression form state
  const [suppressTarget, setSuppressTarget] = useState<Finding | null>(null);
  const [justification, setJustification] = useState('');

  const loadData = async () => {
    setLoading(true);
    try {
      const [s, ls, h, r, sup] = await Promise.all([
        fetchDashboardStats().catch(() => null),
        fetchLatestScan().catch(() => null),
        fetchScanHistory().catch(() => []),
        fetchRepositories().catch(() => []),
        fetchSuppressions().catch(() => []),
      ]);
      setStats(s);
      setLatestScan(ls);
      setHistory(h);
      setRepos(r);
      setSuppressions(sup);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      loadData();
    }
  }, [isOpen]);

  const handleTriggerScan = async () => {
    setScanning(true);
    try {
      const res = await triggerLocalScan();
      setLatestScan(res);
      await loadData();
    } catch (err) {
      console.error(err);
    } finally {
      setScanning(false);
    }
  };

  const runCommandInTerminal = async (cmdToRun: string) => {
    if (!cmdToRun.trim() || terminalExecuting) return;
    setTerminalExecuting(true);
    const cmd = cmdToRun.trim();
    try {
      const res = await executeTerminalCommand(cmd);
      setTerminalHistory(prev => [...prev, {
        command: cmd,
        stdout: res.stdout,
        stderr: res.stderr,
        returncode: res.returncode,
        duration_ms: res.duration_ms
      }]);
      setTerminalInput('');
      setTimeout(() => terminalBottomRef.current?.scrollIntoView({ behavior: 'smooth' }), 100);
    } catch (err: any) {
      setTerminalHistory(prev => [...prev, {
        command: cmd,
        stdout: '',
        stderr: err.message || 'Execution error',
        returncode: 1,
        duration_ms: 0
      }]);
    } finally {
      setTerminalExecuting(false);
    }
  };

  const handleCreateSuppression = async () => {
    if (!suppressTarget || !justification.trim()) return;
    try {
      await createSuppression(
        suppressTarget.fingerprint,
        suppressTarget.rule_id,
        suppressTarget.file,
        justification.trim()
      );
      setSuppressTarget(null);
      setJustification('');
      await loadData();
    } catch (e) {
      console.error(e);
    }
  };

  if (!isOpen) return null;

  const findings = latestScan?.findings || [];
  const filteredFindings = findings.filter((f) => {
    const matchesSev = severityFilter === 'ALL' || f.severity === severityFilter;
    const matchesSearch =
      f.description.toLowerCase().includes(searchTerm.toLowerCase()) ||
      f.file.toLowerCase().includes(searchTerm.toLowerCase()) ||
      f.rule_id.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesSev && matchesSearch;
  });

  const depFindings = findings.filter((f) => f.module === 'dependencies');
  const cicdFindings = findings.filter((f) => f.module === 'cicd');

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6 bg-black/80 backdrop-blur-md overflow-hidden">
      <div className="relative w-full max-w-7xl h-[92vh] flex flex-col bg-[#0B0F28] border border-[#1F294D] rounded-2xl shadow-2xl overflow-hidden text-left">
        
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#1F294D] bg-[#10152B]/90">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-gradient-to-br from-[#3478FF] to-[#00BFFF] text-white">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2">
                PipelineGuard AI SaaS Dashboard
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#00BFFF]/10 border border-[#00BFFF]/30 text-[#00BFFF]">
                  v1.0.0 Live API
                </span>
              </h2>
              <p className="text-xs text-[#A8B0C8]">Real-time DevSecOps security metrics & vulnerability management</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={handleTriggerScan}
              disabled={scanning}
              className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white bg-[#3478FF] hover:bg-[#00BFFF] transition-all disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
              <span>{scanning ? 'Scanning...' : 'Run Local Scan'}</span>
            </button>

            <button
              onClick={onClose}
              className="p-2 rounded-lg text-[#A8B0C8] hover:text-white hover:bg-[#141B38] transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex items-center gap-1 px-6 bg-[#0E1330] border-b border-[#1F294D] overflow-x-auto text-xs font-medium">
          {[
            { id: 'overview', label: 'Security Overview' },
            { id: 'terminal', label: '💻 Live Terminal' },
            { id: 'findings', label: `Vulnerabilities (${findings.length})` },
            { id: 'dependencies', label: `Dependencies (${depFindings.length})` },
            { id: 'cicd', label: `CI/CD Workflows (${cicdFindings.length})` },
            { id: 'suppressions', label: `Audited Suppressions (${suppressions.length})` },
            { id: 'cli', label: 'CLI & Hook Setup' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`py-3 px-4 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap ${
                activeTab === tab.id
                  ? 'border-[#00BFFF] text-[#00BFFF] font-semibold bg-[#141B38]/40'
                  : 'border-transparent text-[#A8B0C8] hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* Tab Content Area */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          
          {/* TAB 1: OVERVIEW */}
          {activeTab === 'overview' && (
            <div className="space-y-6">
              
              {/* Top Metric Cards */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                  <div className="text-xs text-[#A8B0C8] mb-1">Total Scans Performed</div>
                  <div className="text-2xl font-black font-mono text-white">
                    {stats?.overview.total_scans ?? history.length}
                  </div>
                  <div className="text-[11px] text-[#A8B0C8] mt-1">Local & GitHub App</div>
                </div>

                <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                  <div className="text-xs text-red-400 mb-1">Blocked Commits</div>
                  <div className="text-2xl font-black font-mono text-red-400">
                    {stats?.overview.blocked_scans ?? 0}
                  </div>
                  <div className="text-[11px] text-[#A8B0C8] mt-1">Critical/High findings</div>
                </div>

                <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                  <div className="text-xs text-emerald-400 mb-1">Allowed Commits</div>
                  <div className="text-2xl font-black font-mono text-emerald-400">
                    {stats?.overview.allowed_scans ?? 0}
                  </div>
                  <div className="text-[11px] text-[#A8B0C8] mt-1">Clean policy pass</div>
                </div>

                <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                  <div className="text-xs text-[#00BFFF] mb-1">Risk Score & Grade</div>
                  <div className="text-2xl font-black font-mono text-white flex items-center gap-2">
                    <span>{latestScan?.risk_score ?? 0}/100</span>
                    <span className="text-xs px-2 py-0.5 rounded bg-[#00BFFF]/20 text-[#00BFFF]">
                      Grade {latestScan?.security_grade ?? 'A+'}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#A8B0C8] mt-1">CVSS-weighted posture</div>
                </div>
              </div>

              {/* Latest Scan Verdict Banner */}
              {latestScan && (
                <div className={`p-5 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 ${
                  latestScan.blocked ? 'bg-red-500/10 border-red-500/30' : 'bg-emerald-500/10 border-emerald-500/30'
                }`}>
                  <div className="flex items-center gap-3">
                    {latestScan.blocked ? (
                      <XCircle className="w-8 h-8 text-red-400 flex-shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-8 h-8 text-emerald-400 flex-shrink-0" />
                    )}
                    <div>
                      <h4 className="text-base font-bold text-white">
                        {latestScan.blocked ? 'Security Policy Violation — Commit Blocked' : 'Clean Scan — Commit Allowed'}
                      </h4>
                      <p className="text-xs text-[#A8B0C8] mt-0.5">
                        Target: <span className="font-mono text-white">{latestScan.repo_root}</span> ({latestScan.scan_type} mode) · {latestScan.scan_duration_ms}ms duration
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono px-3 py-1 rounded bg-[#080B20] text-white">
                      Critical: {latestScan.critical} | High: {latestScan.high} | Med: {latestScan.medium}
                    </span>
                  </div>
                </div>
              )}

              {/* Export Report Actions Toolbar */}
              {latestScan && (
                <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D] flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-xs font-bold text-white">
                    <Download className="w-4 h-4 text-[#00BFFF]" />
                    <span>Download Audit Report:</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <a
                      href={`/api/scans/${latestScan.scan_id || 'latest'}/export?format=html`}
                      download={`pipelineguard_${(latestScan.scan_id || 'latest').slice(0, 8)}.html`}
                      target="_blank"
                      rel="noreferrer"
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#080B20] hover:bg-[#3478FF]/30 border border-[#1F294D] hover:border-[#3478FF] text-white transition-all flex items-center gap-1.5"
                    >
                      <span>📄 HTML Audit</span>
                    </a>
                    <a
                      href={`/api/scans/${latestScan.scan_id || 'latest'}/export?format=csv`}
                      download={`pipelineguard_${(latestScan.scan_id || 'latest').slice(0, 8)}.csv`}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#080B20] hover:bg-emerald-500/20 border border-[#1F294D] hover:border-emerald-500/40 text-emerald-300 transition-all flex items-center gap-1.5"
                    >
                      <span>📊 CSV (SOC2)</span>
                    </a>
                    <a
                      href={`/api/scans/${latestScan.scan_id || 'latest'}/export?format=sarif`}
                      download={`pipelineguard_${(latestScan.scan_id || 'latest').slice(0, 8)}.sarif`}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#080B20] hover:bg-purple-500/20 border border-[#1F294D] hover:border-purple-500/40 text-purple-300 transition-all flex items-center gap-1.5"
                    >
                      <span>🛡️ SARIF v2.1</span>
                    </a>
                    <a
                      href={`/api/scans/${latestScan.scan_id || 'latest'}/export?format=markdown`}
                      download={`pipelineguard_${(latestScan.scan_id || 'latest').slice(0, 8)}.md`}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#080B20] hover:bg-cyan-500/20 border border-[#1F294D] hover:border-cyan-500/40 text-cyan-300 transition-all flex items-center gap-1.5"
                    >
                      <span>📝 Markdown</span>
                    </a>
                    <a
                      href={`/api/scans/${latestScan.scan_id || 'latest'}/export?format=json`}
                      download={`pipelineguard_${(latestScan.scan_id || 'latest').slice(0, 8)}.json`}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#080B20] hover:bg-[#A8B0C8]/20 border border-[#1F294D] text-[#A8B0C8] transition-all flex items-center gap-1.5"
                    >
                      <span>📦 JSON</span>
                    </a>
                  </div>
                </div>
              )}

              {/* Historical Scans Table */}
              <div className="p-5 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                  Recent Scan History ({history.length})
                </h3>
                {history.length === 0 ? (
                  <p className="text-xs text-[#A8B0C8]">No scans recorded yet. Run `pipelineguard scan` in terminal.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#1F294D] text-[#A8B0C8]">
                          <th className="py-2.5 px-3">Timestamp</th>
                          <th className="py-2.5 px-3">Type</th>
                          <th className="py-2.5 px-3">Total Findings</th>
                          <th className="py-2.5 px-3">Risk Score</th>
                          <th className="py-2.5 px-3">Verdict</th>
                          <th className="py-2.5 px-3 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1F294D]/60 text-white font-mono">
                        {history.slice(0, 8).map((h, i) => (
                          <tr key={i} className="hover:bg-[#141B38]/50">
                            <td className="py-2.5 px-3">{h.created_at || 'Recent'}</td>
                            <td className="py-2.5 px-3 uppercase text-[#00BFFF]">{h.scan_type || 'staged'}</td>
                            <td className="py-2.5 px-3">{h.total_findings} findings</td>
                            <td className="py-2.5 px-3">{h.risk_score} (Grade {h.security_grade})</td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${h.blocked ? 'bg-red-500/20 text-red-400' : 'bg-emerald-500/20 text-emerald-400'}`}>
                                {h.blocked ? 'BLOCKED' : 'ALLOWED'}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-right">
                              <div className="inline-flex items-center gap-1">
                                <a
                                  href={`/api/scans/${h.id}/export?format=html`}
                                  download
                                  title="Download HTML Audit"
                                  className="p-1 rounded hover:bg-[#1F294D] text-[#00BFFF] transition-colors"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                </a>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

            </div>
          )}

          {/* TAB 2: LIVE WEB TERMINAL CONSOLE */}
          {activeTab === 'terminal' && (
            <div className="space-y-4">
              
              {/* Quick Command Action Chips */}
              <div className="flex flex-wrap items-center gap-2 p-3 rounded-xl bg-[#10152B] border border-[#1F294D]">
                <span className="text-xs font-semibold text-white flex items-center gap-1 mr-2">
                  <TerminalIcon className="w-3.5 h-3.5 text-[#00BFFF]" />
                  <span>Quick Actions:</span>
                </span>

                {[
                  { label: "⚡ Scan Staged", cmd: "pipelineguard scan --staged" },
                  { label: "📊 Status Check", cmd: "pipelineguard status" },
                  { label: "🔍 Scan Sample Secret", cmd: "pipelineguard scan tests/samples/bad_code.py" },
                  { label: "📦 Scan OSV Dependencies", cmd: "pipelineguard scan tests/samples/vulnerable_requirements.txt" },
                  { label: "⚙️ Scan Workflow CI/CD", cmd: "pipelineguard scan tests/samples/bad_workflow.yml" },
                  { label: "📁 Scan Whole Repo", cmd: "pipelineguard scan --all" },
                  { label: "🌐 Scan OWASP NodeGoat", cmd: "pipelineguard scan-url https://github.com/OWASP/NodeGoat" },
                ].map((action, i) => (
                  <button
                    key={i}
                    onClick={() => runCommandInTerminal(action.cmd)}
                    disabled={terminalExecuting}
                    className="px-2.5 py-1 rounded-lg text-xs font-mono bg-[#080B20] text-[#00BFFF] border border-[#1F294D] hover:border-[#3478FF] hover:bg-[#141B38] transition-colors disabled:opacity-50"
                  >
                    {action.label}
                  </button>
                ))}

                <button
                  onClick={() => setTerminalHistory([])}
                  className="ml-auto text-xs text-[#A8B0C8] hover:text-white px-2 py-1 rounded bg-[#080B20] border border-[#1F294D]"
                >
                  Clear Screen
                </button>
              </div>

              {/* Terminal Screen */}
              <div className="rounded-2xl bg-[#050816] border border-[#1F294D] shadow-2xl overflow-hidden font-mono text-xs">
                {/* Titlebar */}
                <div className="flex items-center justify-between px-4 py-2.5 bg-[#0C1126] border-b border-[#1F294D]">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-red-500/80 inline-block" />
                    <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80 inline-block" />
                    <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80 inline-block" />
                    <span className="text-[11px] text-[#A8B0C8] ml-2">pipelineguard-cli@localhost (Active Shell)</span>
                  </div>
                  {terminalExecuting && (
                    <div className="flex items-center gap-1.5 text-xs text-[#00BFFF]">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>Executing...</span>
                    </div>
                  )}
                </div>

                {/* Output log */}
                <div className="p-5 max-h-[420px] overflow-y-auto space-y-4 text-left leading-relaxed">
                  {terminalHistory.map((item, idx) => (
                    <div key={idx} className="space-y-1.5">
                      <div className="flex items-center gap-2 text-[#A8B0C8]">
                        <span className="text-emerald-400 font-bold">PS &gt;</span>
                        <span className="text-white font-bold">{item.command}</span>
                        <span className="text-[10px] text-[#A8B0C8]/60 ml-auto">
                          {item.duration_ms}ms · Exit: {item.returncode}
                        </span>
                      </div>

                      {item.stdout && (
                        <pre className="whitespace-pre-wrap text-white font-mono text-xs pl-2 border-l border-[#1F294D]/60">
                          {item.stdout}
                        </pre>
                      )}

                      {item.stderr && (
                        <pre className="whitespace-pre-wrap text-red-400 font-mono text-xs pl-2 border-l border-red-500/40">
                          {item.stderr}
                        </pre>
                      )}
                    </div>
                  ))}
                  <div ref={terminalBottomRef} />
                </div>

                {/* Input prompt line */}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    runCommandInTerminal(terminalInput);
                  }}
                  className="flex items-center gap-2 px-4 py-3 bg-[#0C1126] border-t border-[#1F294D]"
                >
                  <span className="text-emerald-400 font-bold text-sm">PS &gt;</span>
                  <input
                    type="text"
                    value={terminalInput}
                    onChange={(e) => setTerminalInput(e.target.value)}
                    placeholder="Type command e.g. pipelineguard scan --staged..."
                    disabled={terminalExecuting}
                    className="flex-1 bg-transparent text-white text-xs font-mono focus:outline-none placeholder-[#A8B0C8]/40"
                  />
                  <button
                    type="submit"
                    disabled={terminalExecuting || !terminalInput.trim()}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold text-white bg-[#3478FF] hover:bg-[#00BFFF] disabled:opacity-40 transition-colors flex items-center gap-1"
                  >
                    <span>Run</span>
                    <CornerDownLeft className="w-3 h-3" />
                  </button>
                </form>

              </div>

            </div>
          )}

          {/* TAB 3: VULNERABILITY EXPLORER */}
          {activeTab === 'findings' && (
            <div className="space-y-4">
              
              {/* Search & Filter Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-[#10152B] border border-[#1F294D]">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="absolute left-3 top-2.5 w-4 h-4 text-[#A8B0C8]" />
                  <input
                    type="text"
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    placeholder="Search by file, rule ID, or description..."
                    className="w-full pl-9 pr-3 py-1.5 bg-[#080B20] border border-[#1F294D] rounded-lg text-xs text-white placeholder-[#A8B0C8]/60 focus:outline-none focus:border-[#3478FF]"
                  />
                </div>

                <div className="flex items-center gap-1">
                  {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                        severityFilter === sev ? 'bg-[#3478FF] text-white' : 'text-[#A8B0C8] hover:text-white bg-[#080B20]'
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              </div>

              {/* Findings List */}
              <div className="space-y-3">
                {filteredFindings.length === 0 ? (
                  <div className="p-8 text-center bg-[#10152B] border border-[#1F294D] rounded-xl text-xs text-[#A8B0C8]">
                    No findings match the selected criteria.
                  </div>
                ) : (
                  filteredFindings.map((f, i) => {
                    const isCrit = f.severity === 'CRITICAL';
                    const isHigh = f.severity === 'HIGH';
                    const badgeClass = isCrit
                      ? 'bg-red-500/20 text-red-400 border-red-500/40'
                      : isHigh
                      ? 'bg-amber-500/20 text-amber-400 border-amber-500/40'
                      : 'bg-blue-500/20 text-blue-400 border-blue-500/40';

                    return (
                      <div key={i} className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase ${badgeClass}`}>
                              {f.severity}
                            </span>
                            <span className="text-xs font-mono text-[#00BFFF]">{f.rule_id}</span>
                            <span className="text-xs text-[#A8B0C8]">· {f.category}</span>
                            {f.cve && <span className="text-xs font-mono text-purple-400 font-semibold">({f.cve})</span>}
                          </div>
                          
                          <div className="flex items-center gap-3">
                            <span className="text-xs font-mono text-[#A8B0C8] flex items-center gap-1">
                              <FileCode className="w-3.5 h-3.5 text-[#00BFFF]" />
                              <span>{f.file}:{f.line}</span>
                            </span>

                            <button
                              onClick={() => setSuppressTarget(f)}
                              className="text-[11px] text-[#A8B0C8] hover:text-white underline"
                            >
                              Suppress...
                            </button>
                          </div>
                        </div>

                        <div className="text-sm font-semibold text-white">{f.description}</div>

                        {f.match && (
                          <div className="text-xs font-mono p-2.5 rounded bg-[#080B20] border border-[#1F294D] text-[#00BFFF]">
                            Match: {f.match}
                          </div>
                        )}

                        {f.remediation && (
                          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-xs text-emerald-300">
                            <span className="font-bold">Fix: </span> {f.remediation}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>

            </div>
          )}

          {/* TAB 3: DEPENDENCY SECURITY */}
          {activeTab === 'dependencies' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                <h3 className="text-sm font-bold text-white mb-2 flex items-center gap-2">
                  <PackageSearch className="w-4 h-4 text-[#00BFFF]" />
                  <span>Google OSV Vulnerability Intelligence</span>
                </h3>
                <p className="text-xs text-[#A8B0C8]">
                  Dependencies parsed from requirements.txt, pyproject.toml, package.json, go.mod, and Cargo.toml. 
                  Directly verified against the Google Open Source Vulnerabilities database.
                </p>
              </div>

              <div className="space-y-3">
                {depFindings.length === 0 ? (
                  <div className="p-8 text-center bg-[#10152B] border border-[#1F294D] rounded-xl text-xs text-[#A8B0C8]">
                    No vulnerable dependencies detected.
                  </div>
                ) : (
                  depFindings.map((f, i) => (
                    <div key={i} className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono font-bold text-red-400">{f.cve || f.rule_id}</span>
                        <span className="text-xs font-mono text-[#A8B0C8]">{f.file}:{f.line}</span>
                      </div>
                      <div className="text-sm text-white font-medium">{f.description}</div>
                      <div className="text-xs font-mono text-[#00BFFF] p-2 bg-[#080B20] rounded border border-[#1F294D]">
                        Installed: {f.match}
                      </div>
                      <div className="text-xs text-emerald-300">{f.remediation}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* TAB 4: CI/CD WORKFLOWS */}
          {activeTab === 'cicd' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                <h3 className="text-sm font-bold text-white mb-2 flex items-center gap-2">
                  <Workflow className="w-4 h-4 text-[#7655FF]" />
                  <span>GitHub Actions Pipeline Security Analysis</span>
                </h3>
                <p className="text-xs text-[#A8B0C8]">
                  Static analysis of `.github/workflows/*.yml` inspecting permissions, unpinned action hashes, 
                  pull_request_target misuse, and expression injection in run steps.
                </p>
              </div>

              <div className="space-y-3">
                {cicdFindings.length === 0 ? (
                  <div className="p-8 text-center bg-[#10152B] border border-[#1F294D] rounded-xl text-xs text-[#A8B0C8]">
                    No CI/CD pipeline vulnerabilities detected in workflows.
                  </div>
                ) : (
                  cicdFindings.map((f, i) => (
                    <div key={i} className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono font-bold text-amber-400">{f.rule_id}</span>
                        <span className="text-xs font-mono text-[#A8B0C8]">{f.file}:{f.line}</span>
                      </div>
                      <div className="text-sm text-white font-medium">{f.description}</div>
                      <div className="text-xs text-emerald-300">{f.remediation}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* TAB 5: AUDITED SUPPRESSIONS */}
          {activeTab === 'suppressions' && (
            <div className="space-y-4">
              <div className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D]">
                <h3 className="text-sm font-bold text-white mb-2 flex items-center gap-2">
                  <BrainCircuit className="w-4 h-4 text-[#00BFFF]" />
                  <span>Audited Risk Acceptance & Suppressions</span>
                </h3>
                <p className="text-xs text-[#A8B0C8]">
                  Accepted security risks must include recorded justification and author identity. 
                  Suppressed findings will not block local commits or pull request checks.
                </p>
              </div>

              <div className="space-y-3">
                {suppressions.length === 0 ? (
                  <div className="p-8 text-center bg-[#10152B] border border-[#1F294D] rounded-xl text-xs text-[#A8B0C8]">
                    No active risk suppressions.
                  </div>
                ) : (
                  suppressions.map((s, i) => (
                    <div key={i} className="p-4 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-mono font-bold text-white">{s.rule_id}</span>
                        <span className="text-xs text-[#A8B0C8]">Author: {s.author}</span>
                      </div>
                      <div className="text-xs text-white">File: <code className="text-[#00BFFF]">{s.file}</code></div>
                      <div className="text-xs text-amber-300">Justification: "{s.justification}"</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* TAB 6: CLI & HOOK SETUP */}
          {activeTab === 'cli' && (
            <div className="space-y-4">
              <div className="p-5 rounded-xl bg-[#10152B] border border-[#1F294D] space-y-3">
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Terminal className="w-5 h-5 text-[#00BFFF]" />
                  <span>Install PipelineGuard CLI Locally</span>
                </h3>
                <p className="text-xs text-[#A8B0C8]">
                  Run the following commands inside any local Git repository to activate pre-commit blocking:
                </p>

                <div className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] font-mono text-xs text-[#00BFFF] space-y-2">
                  <div># 1. Install CLI</div>
                  <div className="text-white">pip install -e .</div>
                  <div className="pt-2"># 2. Initialize repository and install pre-commit hook</div>
                  <div className="text-white">pipelineguard init</div>
                  <div className="pt-2"># 3. Test scanning staged changes</div>
                  <div className="text-white">pipelineguard scan --staged</div>
                </div>
              </div>
            </div>
          )}

        </div>

      </div>

      {/* Suppression Dialog Modal */}
      {suppressTarget && (
        <div className="fixed inset-0 z-60 flex items-center justify-center p-4 bg-black/70">
          <div className="w-full max-w-lg p-6 rounded-2xl bg-[#10152B] border border-[#1F294D] space-y-4 shadow-2xl">
            <h3 className="text-base font-bold text-white">Suppress Finding (Audited Override)</h3>
            <div className="text-xs text-[#A8B0C8]">
              Rule: <span className="text-[#00BFFF] font-mono">{suppressTarget.rule_id}</span> in <span className="font-mono text-white">{suppressTarget.file}</span>
            </div>

            <div>
              <label className="block text-xs font-semibold text-white mb-1.5">Business / Security Justification:</label>
              <textarea
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="e.g. Mock test credential in integration fixture..."
                rows={3}
                className="w-full p-2.5 bg-[#080B20] border border-[#1F294D] rounded-lg text-xs text-white focus:outline-none focus:border-[#3478FF]"
              />
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                onClick={() => setSuppressTarget(null)}
                className="px-4 py-2 rounded-lg text-xs text-[#A8B0C8] hover:text-white"
              >
                Cancel
              </button>
              <button
                onClick={handleCreateSuppression}
                disabled={!justification.trim()}
                className="px-4 py-2 rounded-lg text-xs font-semibold text-white bg-[#3478FF] hover:bg-[#00BFFF] disabled:opacity-50"
              >
                Confirm Suppression
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};
