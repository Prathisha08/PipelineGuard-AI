import React from 'react';
import { KeyRound, ShieldAlert, GitPullRequest, Cog } from 'lucide-react';

export const ProblemSection: React.FC = () => {
  const problems = [
    {
      icon: KeyRound,
      badge: "Problem 1",
      title: "Exposed API Keys & Credentials",
      desc: "Hardcoded AWS keys, GitHub tokens, and private SSH keys are scraped by automated botnets within seconds of being pushed to public or internal repositories.",
      stat: "85% of breaches",
      statLabel: "involve stolen credentials"
    },
    {
      icon: ShieldAlert,
      badge: "Problem 2",
      title: "Vulnerable Dependencies",
      desc: "Complex transitive dependency graphs hide known CVEs and malicious typosquatted packages like colourama or reqeusts that silently poison production builds.",
      stat: "250,000+",
      statLabel: "open source vulnerabilities"
    },
    {
      icon: GitPullRequest,
      badge: "Problem 3",
      title: "Malicious Pull Request Changes",
      desc: "Untrusted contributors or hijacked accounts submit pull requests containing obfuscated eval() payloads, reverse shells, or backdoor listeners disguised as bug fixes.",
      stat: "3x increase",
      statLabel: "in supply chain PR attacks"
    },
    {
      icon: Cog,
      badge: "Problem 4",
      title: "Misconfigured CI/CD Pipelines",
      desc: "GitHub Actions workflows with excessive write-all permissions, unpinned commit SHAs, and expression injection give attackers complete runner takeover.",
      stat: "90% of workflows",
      statLabel: "use unpinned mutable tags"
    },
  ];

  return (
    <section className="relative py-20 border-t border-[#1F294D]/40 bg-[#080B20]">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16 space-y-4">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-red-500/30 bg-red-500/10 text-xs font-semibold text-red-400">
            <span>The Software Supply Chain Vulnerability</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            Security Risks Should Never Reach Production.
          </h2>
          <p className="text-base text-[#A8B0C8] leading-relaxed">
            Modern development velocity means vulnerabilities propagate rapidly through codebases. 
            Reactive scanning in production is too late — protection must happen before git commits and merges.
          </p>
        </div>

        {/* 4 Problem Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
          {problems.map((p, idx) => {
            const Icon = p.icon;
            return (
              <div
                key={idx}
                className="relative flex flex-col justify-between p-6 rounded-2xl bg-[#10152B] border border-[#1F294D] hover:border-[#3478FF]/50 transition-all duration-300 hover:shadow-2xl hover:shadow-[#3478FF]/10 group"
              >
                <div>
                  <div className="flex items-center justify-between mb-4">
                    <div className="p-3 rounded-xl bg-[#141B38] border border-[#1F294D] text-[#00BFFF] group-hover:text-[#3478FF] transition-colors">
                      <Icon className="w-5 h-5" />
                    </div>
                    <span className="text-[11px] font-mono font-medium text-[#A8B0C8] px-2 py-0.5 rounded bg-[#141B38]">
                      {p.badge}
                    </span>
                  </div>

                  <h3 className="text-lg font-bold text-white mb-2.5 tracking-tight group-hover:text-[#00BFFF] transition-colors">
                    {p.title}
                  </h3>

                  <p className="text-xs text-[#A8B0C8] leading-relaxed">
                    {p.desc}
                  </p>
                </div>

                <div className="pt-6 mt-6 border-t border-[#1F294D]/60">
                  <div className="text-lg font-extrabold text-white font-mono">{p.stat}</div>
                  <div className="text-[11px] text-[#A8B0C8]">{p.statLabel}</div>
                </div>
              </div>
            );
          })}
        </div>

      </div>
    </section>
  );
};
