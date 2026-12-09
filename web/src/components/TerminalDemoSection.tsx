import React, { useState } from 'react';
import { Terminal, Copy, Check, ShieldCheck, XCircle, AlertTriangle } from 'lucide-react';

export const TerminalDemoSection: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'powershell' | 'bash' | 'commands'>('powershell');
  const [copied, setCopied] = useState(false);

  const installCommand = 'pip install pipelineguard\npipelineguard init';

  const copyToClipboard = () => {
    navigator.clipboard.writeText(installCommand);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <section id="terminal" className="py-24 bg-[#080B20] border-t border-[#1F294D]/40 relative">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-16 space-y-4">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[#3478FF]/30 bg-[#3478FF]/10 text-xs font-semibold text-[#00BFFF]">
            <span>Cross-Platform Developer Protection</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            Stop Security Problems Before Git Commit.
          </h2>
          <p className="text-base text-[#A8B0C8] leading-relaxed">
            PipelineGuard installs directly into your repository as a native pre-commit hook. 
            Supported across Windows PowerShell, CMD, Linux Bash, macOS Zsh, and IDE integrated terminals.
          </p>
        </div>

        {/* Terminal Container */}
        <div className="max-w-4xl mx-auto rounded-2xl bg-[#0B0F28] border border-[#1F294D] shadow-2xl overflow-hidden font-mono text-xs sm:text-sm">
          
          {/* Terminal Titlebar */}
          <div className="flex items-center justify-between px-4 py-3 bg-[#10152B] border-b border-[#1F294D]">
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-red-500/80 inline-block" />
              <span className="w-3 h-3 rounded-full bg-amber-500/80 inline-block" />
              <span className="w-3 h-3 rounded-full bg-emerald-500/80 inline-block" />
              <span className="text-xs text-[#A8B0C8] ml-2 font-sans font-medium flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-[#00BFFF]" />
                <span>PipelineGuard AI — Terminal Guard</span>
              </span>
            </div>

            {/* Platform Tabs */}
            <div className="flex items-center gap-1 bg-[#080B20] p-1 rounded-lg border border-[#1F294D]">
              <button
                onClick={() => setActiveTab('powershell')}
                className={`px-2.5 py-1 rounded text-xs transition-colors ${activeTab === 'powershell' ? 'bg-[#3478FF] text-white' : 'text-[#A8B0C8] hover:text-white'}`}
              >
                PowerShell
              </button>
              <button
                onClick={() => setActiveTab('bash')}
                className={`px-2.5 py-1 rounded text-xs transition-colors ${activeTab === 'bash' ? 'bg-[#3478FF] text-white' : 'text-[#A8B0C8] hover:text-white'}`}
              >
                Bash / Zsh
              </button>
              <button
                onClick={() => setActiveTab('commands')}
                className={`px-2.5 py-1 rounded text-xs transition-colors ${activeTab === 'commands' ? 'bg-[#3478FF] text-white' : 'text-[#A8B0C8] hover:text-white'}`}
              >
                CLI Reference
              </button>
            </div>
          </div>

          {/* Terminal Body */}
          <div className="p-6 space-y-4 text-left leading-relaxed overflow-x-auto min-h-[360px]">
            {activeTab === 'powershell' && (
              <>
                <div className="text-[#A8B0C8]">
                  <span className="text-[#00BFFF]">PS C:\projects\payments-api&gt;</span> git add .
                </div>
                <div className="text-[#A8B0C8]">
                  <span className="text-[#00BFFF]">PS C:\projects\payments-api&gt;</span> git commit -m "Add payment processor credentials"
                </div>

                <div className="pt-2 text-white">
                  <span className="text-[#00BFFF] font-bold">🛡️  PIPELINEGUARD AI — SECURITY SCAN</span>
                  <div className="text-xs text-[#A8B0C8]">   Secure Every Commit. Protect Every Pipeline.</div>
                </div>

                <div className="text-xs text-[#A8B0C8]">
                  Scanning staged changes... (142ms)
                </div>

                <div className="space-y-2 pt-1">
                  <div className="text-red-400">
                    <span className="font-bold">[CRITICAL] Secret detected: AWS Access Key ID</span>
                    <div className="text-[#A8B0C8] ml-4">File: config/aws.py:12</div>
                    <div className="text-[#00BFFF] ml-4">Match: AKIA************MPLE</div>
                    <div className="text-emerald-400 ml-4">Fix: Move key to AWS Secrets Manager.</div>
                  </div>

                  <div className="text-amber-400">
                    <span className="font-bold">[HIGH] Vulnerable dependency: requests==2.28.0 (GHSA-j8r2-6x86-q33q)</span>
                    <div className="text-[#A8B0C8] ml-4">File: requirements.txt:4</div>
                    <div className="text-emerald-400 ml-4">Fix: Upgrade requests to &gt;= 2.31.0</div>
                  </div>

                  <div className="text-emerald-400">
                    <span className="font-bold">[PASS] CI/CD Workflow Security</span>
                    <div className="text-[#A8B0C8] ml-4">All .github/workflows/*.yml pinned to SHA.</div>
                  </div>
                </div>

                <div className="pt-3 border-t border-[#1F294D]/60 space-y-1">
                  <div className="text-white font-bold">Summary: Critical: 1 | High: 1 | Medium: 0</div>
                  <div className="text-red-400 font-bold tracking-wide">
                    ⛔ SECURITY SCAN FAILED — COMMIT BLOCKED
                  </div>
                  <div className="text-xs text-[#A8B0C8]">
                    Fix the security issues above and run `git add` before committing again.
                  </div>
                </div>
              </>
            )}

            {activeTab === 'bash' && (
              <>
                <div className="text-[#A8B0C8]">
                  <span className="text-emerald-400">developer@macbook:~/payments-api$</span> git add .
                </div>
                <div className="text-[#A8B0C8]">
                  <span className="text-emerald-400">developer@macbook:~/payments-api$</span> git commit -m "Update authentication handler"
                </div>

                <div className="pt-2 text-white">
                  <span className="text-[#00BFFF] font-bold">🛡️  PIPELINEGUARD AI — SECURITY SCAN</span>
                </div>

                <div className="space-y-2 pt-1 text-emerald-400">
                  <div>[PASS] Secret Leakage Detection</div>
                  <div>[PASS] Malicious Pull Request Analysis</div>
                  <div>[PASS] Third-Party OSV Dependency Verification</div>
                  <div>[PASS] GitHub Actions Pipeline Security</div>
                </div>

                <div className="pt-3 border-t border-[#1F294D]/60 space-y-1">
                  <div className="text-white font-bold">Risk Score: 0.0/100 (Grade: A+)</div>
                  <div className="text-emerald-400 font-bold tracking-wide">
                    ✅ COMMIT ALLOWED
                  </div>
                  <div className="text-xs text-[#A8B0C8]">
                    [main a7d4c81] Update authentication handler (2 files changed)
                  </div>
                </div>
              </>
            )}

            {activeTab === 'commands' && (
              <div className="space-y-3 text-xs">
                <div>
                  <span className="text-[#00BFFF] font-bold">pipelineguard init</span>
                  <div className="text-[#A8B0C8] ml-4">Initialize .pipelineguard.yml and configure pre-commit hook</div>
                </div>
                <div>
                  <span className="text-[#00BFFF] font-bold">pipelineguard scan --staged</span>
                  <div className="text-[#A8B0C8] ml-4">Scan only staged files before running git commit</div>
                </div>
                <div>
                  <span className="text-[#00BFFF] font-bold">pipelineguard scan --all</span>
                  <div className="text-[#A8B0C8] ml-4">Run full audit across all repository files and workflows</div>
                </div>
                <div>
                  <span className="text-[#00BFFF] font-bold">pipelineguard scan-url &lt;url&gt;</span>
                  <div className="text-[#A8B0C8] ml-4">Audit any public GitHub repository directly from the terminal</div>
                </div>
                <div>
                  <span className="text-[#00BFFF] font-bold">pipelineguard watch</span>
                  <div className="text-[#A8B0C8] ml-4">Monitor file saves and automatically re-scan in real time</div>
                </div>
              </div>
            )}
          </div>

          {/* Quick Install Footer */}
          <div className="px-6 py-4 bg-[#10152B] border-t border-[#1F294D] flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-2 text-xs text-[#A8B0C8]">
              <span className="text-white font-semibold">Install CLI:</span>
              <code className="text-[#00BFFF] bg-[#080B20] px-2.5 py-1 rounded border border-[#1F294D]">
                pip install -e .
              </code>
            </div>

            <button
              onClick={copyToClipboard}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-white bg-[#3478FF] hover:bg-[#00BFFF] transition-colors"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy Command'}</span>
            </button>
          </div>

        </div>

      </div>
    </section>
  );
};
