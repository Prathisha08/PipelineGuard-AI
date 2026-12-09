import React from 'react';
import { Shield, ArrowRight, ExternalLink } from 'lucide-react';

interface FooterProps {
  onScrollToScanner: () => void;
  onOpenDashboard: () => void;
}

export const Footer: React.FC<FooterProps> = ({ onScrollToScanner, onOpenDashboard }) => {
  return (
    <footer className="bg-[#050714] border-t border-[#1F294D] relative overflow-hidden">
      
      {/* FINAL CTA SECTION */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-20">
        <div className="relative rounded-3xl bg-gradient-to-br from-[#10152B] via-[#0E1433] to-[#141B38] border border-[#1F294D] p-8 sm:p-14 text-center overflow-hidden shadow-2xl">
          
          {/* Subtle Ambient Background glow */}
          <div className="absolute top-0 right-1/4 w-80 h-80 bg-[#3478FF]/15 blur-[90px] pointer-events-none" />
          <div className="absolute bottom-0 left-1/4 w-80 h-80 bg-[#7655FF]/15 blur-[90px] pointer-events-none" />

          <div className="relative z-10 max-w-2xl mx-auto space-y-5">
            <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight">
              Build Secure Software From the Very First Commit.
            </h2>
            <p className="text-base text-[#A8B0C8] leading-relaxed">
              Protect your code, dependencies, and delivery pipelines with PipelineGuard AI.
            </p>

            <div className="flex flex-wrap items-center justify-center gap-4 pt-4">
              <button
                onClick={onScrollToScanner}
                className="flex items-center gap-2 px-7 py-3.5 rounded-xl font-semibold text-white bg-gradient-to-r from-[#3478FF] to-[#00BFFF] hover:opacity-95 shadow-xl shadow-[#3478FF]/30 transition-all transform active:scale-95"
              >
                <span>Start Scanning</span>
                <ArrowRight className="w-4 h-4" />
              </button>

              <button
                onClick={onOpenDashboard}
                className="flex items-center gap-2 px-6 py-3.5 rounded-xl font-medium text-white border border-[#1F294D] hover:border-[#3478FF] bg-[#080B20] transition-colors"
              >
                <svg className="w-4 h-4 fill-current" viewBox="0 0 24 24">
                  <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z"/>
                </svg>
                <span>Connect GitHub</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* FOOTER LINKS & BRANDING */}
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pb-12 pt-6 border-t border-[#1F294D]/40">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-8 mb-12">
          
          {/* Brand info */}
          <div className="col-span-2 space-y-4">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-[#3478FF] to-[#00BFFF] flex items-center justify-center text-white">
                <Shield className="w-4 h-4" />
              </div>
              <span className="text-lg font-bold text-white tracking-tight">PipelineGuard AI</span>
            </div>
            <p className="text-xs text-[#A8B0C8] max-w-sm leading-relaxed">
              Production-Ready, Real-Time GitHub Security and DevSecOps Platform. 
              Detect security problems before developers commit, push, or merge dangerous code into GitHub.
            </p>
            <div className="text-xs text-[#A8B0C8]/60">
              © {new Date().getFullYear()} PipelineGuard AI. All rights reserved.
            </div>
          </div>

          {/* Links Col 1 */}
          <div className="space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-white">Platform</h4>
            <ul className="space-y-2 text-xs text-[#A8B0C8]">
              <li><a href="#layers" className="hover:text-white transition-colors">Secret Detection</a></li>
              <li><a href="#layers" className="hover:text-white transition-colors">Malicious Code Detection</a></li>
              <li><a href="#layers" className="hover:text-white transition-colors">OSV Dependency Scanner</a></li>
              <li><a href="#layers" className="hover:text-white transition-colors">CI/CD Pipeline Security</a></li>
              <li><a href="#layers" className="hover:text-white transition-colors">Alert Prioritization</a></li>
            </ul>
          </div>

          {/* Links Col 2 */}
          <div className="space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-white">Developers</h4>
            <ul className="space-y-2 text-xs text-[#A8B0C8]">
              <li><a href="#terminal" className="hover:text-white transition-colors">CLI Installation</a></li>
              <li><a href="#terminal" className="hover:text-white transition-colors">Git Pre-Commit Hook</a></li>
              <li><a href="#scanner" className="hover:text-white transition-colors">URL Repo Scanner</a></li>
              <li><button onClick={onOpenDashboard} className="hover:text-white transition-colors">API Reference</button></li>
            </ul>
          </div>

          {/* Links Col 3 */}
          <div className="space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-white">Security & Legal</h4>
            <ul className="space-y-2 text-xs text-[#A8B0C8]">
              <li><a href="#" className="hover:text-white transition-colors">Security Disclosure</a></li>
              <li><a href="#" className="hover:text-white transition-colors">Privacy Policy</a></li>
              <li><a href="#" className="hover:text-white transition-colors">Terms of Service</a></li>
              <li><a href="#" className="hover:text-white transition-colors">Zero-Retention Policy</a></li>
            </ul>
          </div>

        </div>
      </div>
    </footer>
  );
};
