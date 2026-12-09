import React from 'react';
import { HeroCanvas } from './HeroCanvas';
import { ShieldCheck, GitCommit, ArrowRight, Sparkles, Terminal } from 'lucide-react';

interface HeroSectionProps {
  onScrollToScanner: () => void;
  onOpenDashboard: () => void;
}

export const HeroSection: React.FC<HeroSectionProps> = ({ onScrollToScanner, onOpenDashboard }) => {
  return (
    <section className="relative overflow-hidden pt-8 pb-16 lg:pt-14 lg:pb-24">
      {/* Background ambient lighting */}
      <div className="absolute top-0 left-1/4 -translate-x-1/2 w-[500px] h-[500px] bg-[#3478FF]/10 blur-[140px] pointer-events-none" />
      <div className="absolute top-1/3 right-1/4 w-[600px] h-[600px] bg-[#7655FF]/10 blur-[150px] pointer-events-none" />

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-8 items-center">
          
          {/* LEFT SIDE: Hero Headline & Description */}
          <div className="lg:col-span-7 space-y-7 text-left z-10">
            
            {/* Tag badge */}
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full border border-[#1F294D] bg-[#10152B]/80 text-xs font-medium text-[#00BFFF] shadow-inner">
              <span className="flex h-2 w-2 rounded-full bg-[#00BFFF] animate-pulse" />
              <span>Real-Time GitHub & DevSecOps Platform</span>
            </div>

            {/* Main Headline */}
            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.12] text-white">
              Secure Your Software.{' '}
              <br className="hidden sm:inline" />
              <span className="bg-gradient-to-r from-[#00BFFF] via-[#3478FF] to-[#7655FF] bg-clip-text text-transparent">
                Before It Ships.
              </span>
            </h1>

            {/* Supporting description */}
            <p className="text-base sm:text-lg text-[#A8B0C8] max-w-2xl leading-relaxed font-normal">
              PipelineGuard AI continuously protects your software supply chain by detecting exposed secrets, vulnerable dependencies, malicious code, and CI/CD security risks — <strong className="text-white font-medium">before they reach production</strong>.
            </p>

            {/* CTAs */}
            <div className="flex flex-wrap items-center gap-4 pt-2">
              <button
                onClick={onScrollToScanner}
                className="flex items-center justify-center gap-2.5 px-7 py-3.5 rounded-xl font-semibold text-white bg-gradient-to-r from-[#3478FF] to-[#00BFFF] hover:opacity-95 shadow-xl shadow-[#3478FF]/30 hover:shadow-[#00BFFF]/40 transition-all transform active:scale-95"
              >
                <span>Start Scanning</span>
                <ArrowRight className="w-4 h-4" />
              </button>

              <button
                onClick={onOpenDashboard}
                className="flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl font-medium text-white border border-[#1F294D] hover:border-[#3478FF] bg-[#10152B]/60 hover:bg-[#141B38] transition-all"
              >
                <span>Explore the Platform</span>
              </button>
            </div>

            {/* Small Trust Message */}
            <div className="flex items-center gap-2 text-xs font-medium text-[#A8B0C8] pt-1">
              <GitCommit className="w-4 h-4 text-[#00BFFF]" />
              <span>Security starts at your first commit.</span>
            </div>

          </div>

          {/* RIGHT SIDE: Impressive Futuristic 3D Visual */}
          <div className="lg:col-span-5 relative flex items-center justify-center">
            <HeroCanvas />
          </div>

        </div>
      </div>
    </section>
  );
};
