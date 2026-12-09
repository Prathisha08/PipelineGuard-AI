import React, { useState } from 'react';
import { Shield, ChevronDown, Terminal, BookOpen, Layers, ExternalLink, Zap } from 'lucide-react';

interface NavbarProps {
  onOpenDashboard: (defaultTab?: string) => void;
  onScrollToScanner: () => void;
  currentUser?: any;
  onLogout?: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({ onOpenDashboard, onScrollToScanner, currentUser, onLogout }) => {
  const [platformOpen, setPlatformOpen] = useState(false);
  const [solutionsOpen, setSolutionsOpen] = useState(false);

  return (
    <header className="sticky top-0 z-50 w-full border-b border-[#1F294D]/60 bg-[#080B20]/80 backdrop-blur-xl">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-20 flex items-center justify-between">
        
        {/* Brand Logo */}
        <div className="flex items-center gap-3 cursor-pointer" onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}>
          <div className="relative flex items-center justify-center w-10 h-10 rounded-xl bg-gradient-to-br from-[#3478FF] via-[#7655FF] to-[#00BFFF] p-[2px] shadow-lg shadow-[#3478FF]/20">
            <div className="w-full h-full bg-[#080B20] rounded-[10px] flex items-center justify-center">
              <Shield className="w-5 h-5 text-[#00BFFF]" />
            </div>
          </div>
          <div>
            <span className="text-xl font-bold tracking-tight text-white flex items-center gap-1.5">
              PipelineGuard <span className="text-[#00BFFF] text-xs px-1.5 py-0.5 rounded bg-[#00BFFF]/10 border border-[#00BFFF]/30">AI</span>
            </span>
          </div>
        </div>

        {/* Center Nav Dropdowns */}
        <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-[#A8B0C8]">
          
          {/* Platform */}
          <div className="relative" onMouseEnter={() => setPlatformOpen(true)} onMouseLeave={() => setPlatformOpen(false)}>
            <button className="flex items-center gap-1.5 hover:text-white transition-colors py-2">
              Platform <ChevronDown className={`w-4 h-4 transition-transform duration-200 ${platformOpen ? 'rotate-180 text-[#3478FF]' : ''}`} />
            </button>
            {platformOpen && (
              <div className="absolute top-full left-0 w-64 p-3 bg-[#10152B] border border-[#1F294D] rounded-xl shadow-2xl shadow-black/80 animate-in fade-in slide-in-from-top-2 duration-150">
                <a href="#layers" className="flex items-start gap-3 p-2 rounded-lg hover:bg-[#141B38] transition-colors">
                  <Shield className="w-4 h-4 text-[#00BFFF] mt-0.5" />
                  <div>
                    <div className="text-white text-xs font-semibold">6 Protection Engines</div>
                    <div className="text-[#A8B0C8] text-[11px]">Secrets, Malicious PRs, OSV, Workflows</div>
                  </div>
                </a>
                <a href="#terminal" className="flex items-start gap-3 p-2 rounded-lg hover:bg-[#141B38] transition-colors">
                  <Terminal className="w-4 h-4 text-[#3478FF] mt-0.5" />
                  <div>
                    <div className="text-white text-xs font-semibold">Pre-Commit CLI</div>
                    <div className="text-[#A8B0C8] text-[11px]">Windows, Linux, macOS terminal hooks</div>
                  </div>
                </a>
              </div>
            )}
          </div>

          {/* Solutions */}
          <div className="relative" onMouseEnter={() => setSolutionsOpen(true)} onMouseLeave={() => setSolutionsOpen(false)}>
            <button className="flex items-center gap-1.5 hover:text-white transition-colors py-2">
              Solutions <ChevronDown className={`w-4 h-4 transition-transform duration-200 ${solutionsOpen ? 'rotate-180 text-[#3478FF]' : ''}`} />
            </button>
            {solutionsOpen && (
              <div className="absolute top-full left-0 w-64 p-3 bg-[#10152B] border border-[#1F294D] rounded-xl shadow-2xl shadow-black/80 animate-in fade-in slide-in-from-top-2 duration-150">
                <div className="p-2 rounded-lg hover:bg-[#141B38] transition-colors cursor-pointer" onClick={onScrollToScanner}>
                  <div className="text-white text-xs font-semibold">GitHub URL Scanner</div>
                  <div className="text-[#A8B0C8] text-[11px]">Instant online repository audit</div>
                </div>
                <div className="p-2 rounded-lg hover:bg-[#141B38] transition-colors cursor-pointer" onClick={onOpenDashboard}>
                  <div className="text-white text-xs font-semibold">SaaS Security Dashboard</div>
                  <div className="text-[#A8B0C8] text-[11px]">Full analytics & vulnerability tracker</div>
                </div>
              </div>
            )}
          </div>

          <a href="#terminal" className="hover:text-white transition-colors">Developers</a>
          <a href="#how-it-works" className="hover:text-white transition-colors">Architecture</a>
          <a href="#scanner" className="hover:text-white transition-colors">Repo Scanner</a>
        </nav>

        {/* Right Action Buttons */}
        <div className="flex items-center gap-3">
          {currentUser ? (
            <>
              <button
                onClick={() => onOpenDashboard('terminal')}
                className="hidden sm:inline-flex items-center gap-1.5 text-xs font-mono font-semibold text-[#00BFFF] px-3 py-1.5 rounded-lg border border-[#00BFFF]/30 bg-[#00BFFF]/10 hover:bg-[#00BFFF]/20 transition-all"
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>Web Terminal</span>
              </button>

              <button
                onClick={() => onOpenDashboard('overview')}
                className="hidden lg:inline-flex items-center gap-1.5 text-xs font-medium text-white px-3 py-1.5 rounded-lg border border-[#1F294D] hover:border-[#3478FF] hover:bg-[#10152B] transition-all"
              >
                <span className="w-2 h-2 rounded-full bg-emerald-400"></span>
                <span>{currentUser.username || currentUser.email}</span>
              </button>

              <button
                onClick={onLogout}
                className="text-xs text-[#A8B0C8] hover:text-white px-2.5 py-1.5 transition-colors"
                title="Log Out"
              >
                Log Out
              </button>
            </>
          ) : (
            <button
              onClick={() => onOpenDashboard()}
              className="text-xs font-medium text-[#A8B0C8] hover:text-white px-3 py-2 transition-colors"
            >
              Log In
            </button>
          )}

          <button
            onClick={() => onOpenDashboard('overview')}
            className="flex items-center gap-2 text-xs sm:text-sm font-semibold text-white px-4 sm:px-5 py-2 sm:py-2.5 rounded-lg bg-gradient-to-r from-[#3478FF] to-[#00BFFF] hover:opacity-95 shadow-lg shadow-[#3478FF]/25 hover:shadow-[#00BFFF]/35 transition-all transform active:scale-95"
          >
            <span>Dashboard</span>
            <span className="text-base leading-none">→</span>
          </button>
        </div>

      </div>
    </header>
  );
};
