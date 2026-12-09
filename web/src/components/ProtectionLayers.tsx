import React, { useState } from 'react';
import { KeyRound, ShieldAlert, PackageSearch, Workflow, BrainCircuit, GitCompare, ChevronRight, CheckCircle2 } from 'lucide-react';

interface ProtectionLayersProps {
  onOpenDashboard: () => void;
}

export const ProtectionLayers: React.FC<ProtectionLayersProps> = ({ onOpenDashboard }) => {
  const [activeTab, setActiveTab] = useState<number | null>(null);

  const layers = [
    {
      id: 1,
      icon: KeyRound,
      name: 'Secret Leakage Detection',
      tag: 'Module 1',
      color: 'from-[#00BFFF] to-[#3478FF]',
      desc: 'Detects AWS keys, GitHub tokens, SSH private keys, passwords, database URLs, and .env files before commit.',
      capabilities: [
        'Shannon entropy random string analysis',
        'Automatic credential masking in all reports',
        'Never transmits secrets to AI or logs',
        'Configurable allowlists with justification',
      ],
      engine: 'High-Entropy Scanner + Regex Rules'
    },
    {
      id: 2,
      icon: ShieldAlert,
      name: 'Malicious Code Detection',
      tag: 'Module 2',
      color: 'from-red-500 to-orange-500',
      desc: 'Discovers obfuscated eval(), base64 decoders, reverse shells, command injections, and unauthorized exfiltration payloads.',
      capabilities: [
        'Subprocess command injection analysis',
        'Reverse shell and socket backdoor rules',
        'Security bypass indicator detection',
        'Confidence scoring with evidence trails',
      ],
      engine: 'AST Analysis & Heuristic Engine'
    },
    {
      id: 3,
      icon: PackageSearch,
      name: 'Third-Party Dependency Security',
      tag: 'Module 3',
      color: 'from-[#3478FF] to-[#7655FF]',
      desc: 'Real integration with Google OSV vulnerability database across Python, Node.js, Go, Rust, and Java dependencies.',
      capabilities: [
        'Live queries to Google OSV REST API',
        'Typosquatted & malicious package checks',
        'Unpinned Git dependency warnings',
        'Zero-hallucination verified CVE data',
      ],
      engine: 'Google OSV + Manifest Parsers'
    },
    {
      id: 4,
      icon: Workflow,
      name: 'CI/CD Pipeline Security',
      tag: 'Module 4',
      color: 'from-[#7655FF] to-pink-500',
      desc: 'Analyzes GitHub Actions workflows (.github/workflows/*.yml) for permission escalation and injection attacks.',
      capabilities: [
        'Detects excessive permissions: write-all',
        'Action commit SHA immutability checks',
        'pull_request_target injection guards',
        'Script expression injection ${{ event.* }}',
      ],
      engine: 'Zizmor-Style Workflow Parser'
    },
    {
      id: 5,
      icon: BrainCircuit,
      name: 'Intelligent Alert Prioritization',
      tag: 'Module 5',
      color: 'from-amber-400 to-orange-500',
      desc: 'Eliminates alert fatigue by deduplicating findings, contextualizing assets (test code vs prod), and scoring risks.',
      capabilities: [
        'Deterministic sha256 fingerprint hashing',
        'Contextual asset evaluation',
        'Audited risk suppression & overrides',
        '0-100 Risk Score & Grade A+ to F',
      ],
      engine: 'Alert Intelligence Engine'
    },
    {
      id: 6,
      icon: GitCompare,
      name: 'Breaking Change Detection',
      tag: 'Module 6',
      color: 'from-emerald-400 to-teal-500',
      desc: 'Monitors dependency upgrades for major SemVer jumps and analyzes repository source code for imported components.',
      capabilities: [
        'Major SemVer version comparison',
        'Source code import reference tracking',
        'Wildcard and loose lockfile alerts',
        'Test impact surface identification',
      ],
      engine: 'SemVer & Static Import Graph'
    },
  ];

  return (
    <section id="layers" className="py-24 bg-[#080B20] border-t border-[#1F294D]/40 relative">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-16 space-y-4">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[#00BFFF]/30 bg-[#00BFFF]/10 text-xs font-semibold text-[#00BFFF]">
            <span>Comprehensive Defense-In-Depth</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            Six Layers of DevSecOps Protection
          </h2>
          <p className="text-base text-[#A8B0C8] leading-relaxed">
            Every layer is powered by dedicated, testable security engines running identically in the developer CLI and the cloud GitHub App.
          </p>
        </div>

        {/* 6 Grid Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {layers.map((layer) => {
            const Icon = layer.icon;
            return (
              <div
                key={layer.id}
                className="flex flex-col justify-between p-7 rounded-2xl bg-[#10152B] border border-[#1F294D] hover:border-[#3478FF] transition-all duration-300 hover:shadow-2xl hover:shadow-[#3478FF]/10 group"
              >
                <div>
                  <div className="flex items-center justify-between mb-5">
                    <div className="p-3 rounded-xl bg-[#141B38] border border-[#1F294D] group-hover:border-[#00BFFF]/50 text-[#00BFFF] transition-colors">
                      <Icon className="w-6 h-6" />
                    </div>
                    <span className="text-xs font-mono font-medium text-[#A8B0C8] px-2.5 py-1 rounded-md bg-[#141B38]">
                      {layer.tag}
                    </span>
                  </div>

                  <h3 className="text-lg font-bold text-white mb-2 tracking-tight group-hover:text-[#00BFFF] transition-colors">
                    {layer.name}
                  </h3>

                  <p className="text-sm text-[#A8B0C8] leading-relaxed mb-6">
                    {layer.desc}
                  </p>

                  <div className="space-y-2 mb-6">
                    {layer.capabilities.map((cap, i) => (
                      <div key={i} className="flex items-center gap-2 text-xs text-[#A8B0C8]">
                        <CheckCircle2 className="w-3.5 h-3.5 text-[#00BFFF] flex-shrink-0" />
                        <span>{cap}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="pt-4 border-t border-[#1F294D] flex items-center justify-between">
                  <span className="text-[11px] font-mono text-[#A8B0C8]/80">{layer.engine}</span>
                  <button
                    onClick={onOpenDashboard}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-[#00BFFF] hover:text-white transition-colors"
                  >
                    <span>View Engine</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

      </div>
    </section>
  );
};
