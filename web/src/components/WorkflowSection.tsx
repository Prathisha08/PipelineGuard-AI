import React from 'react';
import { Code, Terminal, GitPullRequest, CheckCircle2, Rocket } from 'lucide-react';

export const WorkflowSection: React.FC = () => {
  const steps = [
    {
      num: '01',
      icon: Code,
      title: 'Developer Writes Code',
      detail: 'Local changes in VS Code, PyCharm, or any IDE terminal.',
      highlight: 'IDE Environment',
    },
    {
      num: '02',
      icon: Terminal,
      title: 'Pre-Commit Scan',
      detail: 'PipelineGuard hook scans staged files locally in milliseconds.',
      highlight: 'Instant Commit Gate',
    },
    {
      num: '03',
      icon: GitPullRequest,
      title: 'Pull Request Analysis',
      detail: 'GitHub App analyzes diffs, OSV CVEs, and workflow configs.',
      highlight: 'Check Run Annotations',
    },
    {
      num: '04',
      icon: CheckCircle2,
      title: 'Security Validation',
      detail: 'Risk score calculated; blocking findings prevent dangerous merges.',
      highlight: 'Audited Policies',
    },
    {
      num: '05',
      icon: Rocket,
      title: 'Secure Deployment',
      detail: 'Clean, verified software ships confidently to production pipelines.',
      highlight: 'Protected Supply Chain',
    },
  ];

  return (
    <section id="how-it-works" className="py-20 bg-[#080B20] border-t border-[#1F294D]/40 relative overflow-hidden">
      {/* Background glow */}
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-48 bg-[#3478FF]/5 blur-[120px] pointer-events-none" />

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative z-10">
        
        <div className="text-center max-w-3xl mx-auto mb-16 space-y-4">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-[#3478FF]/30 bg-[#3478FF]/10 text-xs font-semibold text-[#00BFFF]">
            <span>Unified DevSecOps Architecture</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
            How PipelineGuard AI Works
          </h2>
          <p className="text-base text-[#A8B0C8] leading-relaxed">
            Continuous verification throughout the software development lifecycle. 
            Scanning happens locally in the terminal before commits, and in the cloud on every pull request.
          </p>
        </div>

        {/* Horizontal Workflow Stepper */}
        <div className="relative">
          {/* Connector Line on Desktop */}
          <div className="hidden lg:block absolute top-1/2 left-8 right-8 h-[2px] -translate-y-6 bg-gradient-to-r from-[#00BFFF] via-[#3478FF] to-[#7655FF] opacity-30 z-0" />

          <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-6 relative z-10">
            {steps.map((s, idx) => {
              const Icon = s.icon;
              return (
                <div
                  key={idx}
                  className="flex flex-col items-center text-center p-6 rounded-2xl bg-[#10152B] border border-[#1F294D] hover:border-[#00BFFF]/50 transition-all duration-300 hover:shadow-xl hover:shadow-[#080B20] hover:-translate-y-1"
                >
                  {/* Step Number & Icon */}
                  <div className="relative mb-5">
                    <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-[#141B38] to-[#10152B] border border-[#1F294D] flex items-center justify-center text-[#00BFFF] shadow-md shadow-black/40">
                      <Icon className="w-6 h-6" />
                    </div>
                    <span className="absolute -top-2 -right-2 px-1.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-[#3478FF] text-white">
                      {s.num}
                    </span>
                  </div>

                  <h3 className="text-base font-bold text-white mb-2 tracking-tight">
                    {s.title}
                  </h3>

                  <p className="text-xs text-[#A8B0C8] leading-relaxed mb-4">
                    {s.detail}
                  </p>

                  <span className="mt-auto inline-block text-[10px] font-semibold tracking-wider uppercase text-[#00BFFF] px-2.5 py-1 rounded-md bg-[#00BFFF]/10 border border-[#00BFFF]/20">
                    {s.highlight}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

      </div>
    </section>
  );
};
