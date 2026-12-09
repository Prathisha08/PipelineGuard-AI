import React from 'react';
import { GitCommit, PackageCheck, Workflow } from 'lucide-react';

export const FeatureBlocks: React.FC = () => {
  const features = [
    {
      icon: GitCommit,
      iconColor: 'text-[#00BFFF]',
      borderColor: 'hover:border-[#00BFFF]/40',
      title: 'Commit Protection',
      description: 'Detect exposed secrets and security risks before vulnerable code enters your repository.',
    },
    {
      icon: PackageCheck,
      iconColor: 'text-[#3478FF]',
      borderColor: 'hover:border-[#3478FF]/40',
      title: 'Supply Chain Security',
      description: 'Identify vulnerable dependencies, malicious packages, and software supply chain risks.',
    },
    {
      icon: Workflow,
      iconColor: 'text-[#7655FF]',
      borderColor: 'hover:border-[#7655FF]/40',
      title: 'Pipeline Integrity',
      description: 'Secure CI/CD workflows and pull requests to prevent dangerous changes from reaching production.',
    },
  ];

  return (
    <section className="relative z-20 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 -mt-4 mb-20">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5 p-2 rounded-2xl bg-[#10152B]/40 border border-[#1F294D]/60 backdrop-blur-md">
        {features.map((feat, idx) => {
          const Icon = feat.icon;
          return (
            <div
              key={idx}
              className={`group p-6 rounded-xl bg-[#10152B]/90 border border-[#1F294D] ${feat.borderColor} transition-all duration-300 hover:shadow-xl hover:shadow-[#080B20] hover:-translate-y-0.5`}
            >
              <div className="flex items-center gap-3.5 mb-3">
                <div className="p-2.5 rounded-lg bg-[#141B38] border border-[#1F294D] group-hover:border-[#3478FF]/40 transition-colors">
                  <Icon className={`w-5 h-5 ${feat.iconColor}`} />
                </div>
                <h3 className="text-base font-semibold text-white tracking-tight">{feat.title}</h3>
              </div>
              <p className="text-sm text-[#A8B0C8] leading-relaxed">
                {feat.description}
              </p>
            </div>
          );
        })}
      </div>
    </section>
  );
};
