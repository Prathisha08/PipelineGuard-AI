import React, { useState } from 'react';
import { Search, Loader2, ShieldCheck, AlertTriangle, XCircle, FileCode, ExternalLink, Copy, Check, Download, Zap, Wrench } from 'lucide-react';
import { scanGitHubUrl, ScanReport } from '../services/api';

export const RepoScannerSection: React.FC = () => {
  const [repoUrl, setRepoUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  const sampleRepos = [
    'https://github.com/pallets/flask',
    'https://github.com/psf/requests',
    'https://github.com/expressjs/express',
  ];

  const handleScan = async (targetUrl?: string) => {
    const url = (targetUrl || repoUrl).trim();
    if (!url) {
      setError('Please enter a valid GitHub repository URL.');
      return;
    }

    setIsScanning(true);
    setError(null);
    setScanResult(null);

    try {
      const result = await scanGitHubUrl(url);
      setScanResult(result);
    } catch (err: any) {
      setError(err.message || 'Scan failed. Ensure the URL is public and in the format https://github.com/owner/repo');
    } finally {
      setIsScanning(false);
    }
  };

  const copyRemediation = (text: string, idx: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(idx);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  return (
    <section id="scanner" className="py-24 bg-[#080B20] border-t border-[#1F294D]/40 relative">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-12 space-y-4">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[#00BFFF]/30 bg-[#00BFFF]/10 text-xs font-semibold text-[#00BFFF]">
            <span>Online Repository Security Analysis</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            Scan Your GitHub Repository in Minutes.
          </h2>
          <p className="text-base text-[#A8B0C8] leading-relaxed">
            Enter any public GitHub repository URL below. Our sandbox securely checks secrets, dependencies, 
            malicious code patterns, and GitHub Actions workflows with zero code execution.
          </p>
        </div>

        {/* Input Box Card */}
        <div className="max-w-3xl mx-auto mb-8 p-3 rounded-2xl bg-[#10152B] border border-[#1F294D] shadow-2xl shadow-black/60">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleScan();
            }}
            className="flex flex-col sm:flex-row items-center gap-3"
          >
            <div className="relative w-full flex items-center">
              <Search className="absolute left-4 w-5 h-5 text-[#A8B0C8]" />
              <input
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repository"
                disabled={isScanning}
                className="w-full pl-12 pr-4 py-3.5 bg-[#080B20] border border-[#1F294D] rounded-xl text-white placeholder-[#A8B0C8]/60 text-sm focus:outline-none focus:border-[#3478FF] transition-all"
              />
            </div>

            <button
              type="submit"
              disabled={isScanning}
              className="w-full sm:w-auto px-8 py-3.5 rounded-xl font-semibold text-white bg-gradient-to-r from-[#3478FF] to-[#00BFFF] hover:opacity-95 shadow-lg shadow-[#3478FF]/30 transition-all flex items-center justify-center gap-2 flex-shrink-0 disabled:opacity-50"
            >
              {isScanning ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Scanning...</span>
                </>
              ) : (
                <span>Scan Repository</span>
              )}
            </button>
          </form>

          {/* Quick links */}
          <div className="flex flex-wrap items-center gap-2 mt-3 pt-3 border-t border-[#1F294D]/60 text-xs text-[#A8B0C8]">
            <span className="font-medium">Try popular open source:</span>
            {sampleRepos.map((sample, i) => (
              <button
                key={i}
                type="button"
                onClick={() => {
                  setRepoUrl(sample);
                  handleScan(sample);
                }}
                disabled={isScanning}
                className="text-[#00BFFF] hover:underline font-mono bg-[#141B38] px-2 py-0.5 rounded border border-[#1F294D]"
              >
                {sample.replace('https://github.com/', '')}
              </button>
            ))}
          </div>
        </div>

        {/* Error message */}
        {error && (
          <div className="max-w-3xl mx-auto p-4 mb-8 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center gap-3">
            <XCircle className="w-5 h-5 text-red-400 flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Real Scan Results Display */}
        {scanResult && (
          <div className="max-w-4xl mx-auto p-6 sm:p-8 rounded-2xl bg-[#10152B] border border-[#1F294D] shadow-2xl animate-in fade-in duration-300">
            
            {/* Header info */}
            <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-[#1F294D]">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-[#141B38] text-[#00BFFF]">
                    {scanResult.scan_type.toUpperCase()} SCAN
                  </span>
                  <span className="text-xs text-[#A8B0C8]">{scanResult.scan_duration_ms}ms execution</span>
                </div>
                <h3 className="text-xl font-bold text-white tracking-tight">{scanResult.repo_root}</h3>
              </div>

              {/* Status Badge */}
              <div className="flex items-center gap-3">
                <div className="text-right">
                  <div className="text-xs text-[#A8B0C8]">Security Grade</div>
                  <div className="text-2xl font-black font-mono text-[#00BFFF]">{scanResult.security_grade}</div>
                </div>
                <div className={`px-4 py-2 rounded-xl text-xs font-bold uppercase tracking-wider flex items-center gap-2 ${scanResult.blocked ? 'bg-red-500/20 text-red-400 border border-red-500/40' : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'}`}>
                  {scanResult.blocked ? <XCircle className="w-4 h-4" /> : <ShieldCheck className="w-4 h-4" />}
                  <span>{scanResult.blocked ? 'COMMIT BLOCKED' : 'CLEAN / ALLOWED'}</span>
                </div>
              </div>
            </div>

            {/* Metrics Breakdown */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 my-6">
              <div className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] text-center">
                <div className="text-xs text-[#A8B0C8] mb-1">Risk Score</div>
                <div className="text-xl font-bold font-mono text-white">{scanResult.risk_score} / 100</div>
              </div>
              <div className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] text-center">
                <div className="text-xs text-red-400 mb-1">Critical Risks</div>
                <div className="text-xl font-bold font-mono text-red-400">{scanResult.critical}</div>
              </div>
              <div className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] text-center">
                <div className="text-xs text-amber-400 mb-1">High Risks</div>
                <div className="text-xl font-bold font-mono text-amber-400">{scanResult.high}</div>
              </div>
              <div className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] text-center">
                <div className="text-xs text-[#00BFFF] mb-1">Total Findings</div>
                <div className="text-xl font-bold font-mono text-white">{scanResult.total_findings}</div>
              </div>
            </div>

            {/* Export Report Toolbar */}
            <div className="mb-6 p-3 rounded-xl bg-[#080B20] border border-[#1F294D] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#A8B0C8]">
                <Download className="w-4 h-4 text-[#00BFFF]" />
                <span>Export Security Audit:</span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <a
                  href={`/api/scans/${scanResult.scan_id}/export?format=html`}
                  download={`pipelineguard_${scanResult.scan_id.slice(0, 8)}.html`}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#141B38] hover:bg-[#3478FF]/30 border border-[#1F294D] hover:border-[#3478FF] text-white transition-all flex items-center gap-1.5"
                >
                  <span>📄 HTML Audit</span>
                </a>
                <a
                  href={`/api/scans/${scanResult.scan_id}/export?format=csv`}
                  download={`pipelineguard_${scanResult.scan_id.slice(0, 8)}.csv`}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#141B38] hover:bg-emerald-500/20 border border-[#1F294D] hover:border-emerald-500/40 text-emerald-300 transition-all flex items-center gap-1.5"
                >
                  <span>📊 CSV (SOC2)</span>
                </a>
                <a
                  href={`/api/scans/${scanResult.scan_id}/export?format=sarif`}
                  download={`pipelineguard_${scanResult.scan_id.slice(0, 8)}.sarif`}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#141B38] hover:bg-purple-500/20 border border-[#1F294D] hover:border-purple-500/40 text-purple-300 transition-all flex items-center gap-1.5"
                >
                  <span>🛡️ SARIF v2.1</span>
                </a>
                <a
                  href={`/api/scans/${scanResult.scan_id}/export?format=markdown`}
                  download={`pipelineguard_${scanResult.scan_id.slice(0, 8)}.md`}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#141B38] hover:bg-cyan-500/20 border border-[#1F294D] hover:border-cyan-500/40 text-cyan-300 transition-all flex items-center gap-1.5"
                >
                  <span>📝 Markdown</span>
                </a>
                <a
                  href={`/api/scans/${scanResult.scan_id}/export?format=json`}
                  download={`pipelineguard_${scanResult.scan_id.slice(0, 8)}.json`}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#141B38] hover:bg-[#A8B0C8]/20 border border-[#1F294D] text-[#A8B0C8] transition-all flex items-center gap-1.5"
                >
                  <span>📦 JSON</span>
                </a>
              </div>
            </div>

            {/* Findings list */}
            <div className="space-y-4">
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">
                Detected Security Issues ({scanResult.findings.length})
              </h4>

              {/* Auto-Patch Banner */}
              {scanResult.findings.length > 0 && (
                <div className="p-4 rounded-xl bg-gradient-to-r from-[#3478FF]/20 to-[#00BFFF]/10 border border-[#3478FF]/40 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-white font-bold text-sm">
                      <Zap className="w-4 h-4 text-amber-400" />
                      <span>⚡ 1-Click Auto-Patch Engine Ready</span>
                    </div>
                    <p className="text-xs text-[#A8B0C8]">
                      PipelineGuard can automatically extract secrets to <code className="text-emerald-300">.env</code>, configure <code className="text-emerald-300">.gitignore</code>, and refactor code to use <code className="text-[#00BFFF]">os.getenv()</code>!
                    </p>
                  </div>
                  <div className="flex items-center gap-2 flex-shrink-0">
                    <div className="px-3 py-1.5 rounded-lg bg-[#080B20] border border-[#1F294D] text-xs font-mono text-white flex items-center gap-1.5">
                      <span className="text-[#00BFFF]">$</span>
                      <span>pipelineguard fix</span>
                    </div>
                  </div>
                </div>
              )}

              {scanResult.findings.length === 0 ? (
                <div className="p-6 rounded-xl bg-[#080B20] border border-[#1F294D] text-center text-sm text-[#A8B0C8]">
                  <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
                  <span>No security vulnerabilities detected in repository files.</span>
                </div>
              ) : (
                scanResult.findings.map((f, idx) => {
                  const isCrit = f.severity === 'CRITICAL';
                  const isHigh = f.severity === 'HIGH';
                  const sevColor = isCrit ? 'text-red-400 bg-red-500/10 border-red-500/30' : (isHigh ? 'text-amber-400 bg-amber-500/10 border-amber-500/30' : 'text-blue-400 bg-blue-500/10 border-blue-500/30');

                  return (
                    <div key={idx} className="p-4 rounded-xl bg-[#080B20] border border-[#1F294D] space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase ${sevColor}`}>
                            {f.severity}
                          </span>
                          <span className="text-xs font-mono text-[#A8B0C8]">{f.rule_id}</span>
                          <span className="text-xs text-[#A8B0C8]">· {f.category}</span>
                        </div>
                        <div className="text-xs font-mono text-[#A8B0C8] flex items-center gap-1">
                          <FileCode className="w-3.5 h-3.5 text-[#00BFFF]" />
                          <span>{f.file}:{f.line}</span>
                        </div>
                      </div>

                      <div className="text-sm font-semibold text-white">{f.description}</div>

                      {f.match && (
                        <div className="text-xs font-mono p-2 rounded bg-[#10152B] border border-[#1F294D] text-[#00BFFF]">
                          Match: {f.match}
                        </div>
                      )}

                      {/* Auto-Patch Solution Box */}
                      {(f.module === 'secrets' || f.category.toLowerCase().includes('password') || f.category.toLowerCase().includes('credential')) && (
                        <div className="p-3.5 rounded-xl bg-[#10152B] border border-[#3478FF]/30 space-y-2.5">
                          <div className="flex items-center justify-between text-xs font-bold text-[#00BFFF]">
                            <span className="flex items-center gap-1.5">
                              <Zap className="w-3.5 h-3.5 text-amber-400" />
                              Auto-Patch Code Solution:
                            </span>
                            <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 font-mono">SAFE REMEDIATION</span>
                          </div>

                          <div className="font-mono text-xs p-2.5 rounded bg-[#080B20] border border-[#1F294D] space-y-1 text-left">
                            <div className="text-red-400/70 line-through">
                              - GMAIL_PASSWORD = "{f.match || 'secret_value'}"
                            </div>
                            <div className="text-emerald-400 font-semibold">
                              + import os
                            </div>
                            <div className="text-emerald-400 font-semibold">
                              + GMAIL_PASSWORD = os.getenv("GMAIL_PASSWORD", "")
                            </div>
                          </div>

                          <div className="text-[11px] text-[#A8B0C8] flex flex-wrap items-center gap-2 pt-1 border-t border-[#1F294D]/60">
                            <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono text-[10px] font-bold">.env</span>
                            <span>Extract secret to local environment:</span>
                            <code className="text-white font-mono bg-[#080B20] px-1.5 py-0.5 rounded border border-[#1F294D]">
                              GMAIL_PASSWORD="your_password_here"
                            </code>
                          </div>
                        </div>
                      )}

                      {f.remediation && (
                        <div className="flex items-start justify-between gap-3 text-xs p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-300">
                          <div>
                            <span className="font-bold">Recommended Fix: </span>
                            {f.remediation}
                          </div>
                          <button
                            onClick={() => copyRemediation(f.remediation, idx)}
                            className="p-1 rounded hover:bg-emerald-500/20 text-emerald-400 transition-colors flex-shrink-0"
                            title="Copy fix"
                          >
                            {copiedIndex === idx ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>

          </div>
        )}

      </div>
    </section>
  );
};
