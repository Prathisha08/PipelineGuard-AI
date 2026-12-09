import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { HeroSection } from './components/HeroSection';
import { FeatureBlocks } from './components/FeatureBlocks';
import { ProblemSection } from './components/ProblemSection';
import { WorkflowSection } from './components/WorkflowSection';
import { ProtectionLayers } from './components/ProtectionLayers';
import { RepoScannerSection } from './components/RepoScannerSection';
import { TerminalDemoSection } from './components/TerminalDemoSection';
import { Footer } from './components/Footer';
import { DashboardModal } from './components/DashboardModal';
import { AuthGate } from './components/AuthGate';
import { getStoredUser, logoutUser } from './services/api';

export const App: React.FC = () => {
  const [currentUser, setCurrentUser] = useState<any | null>(null);
  const [isDashboardOpen, setIsDashboardOpen] = useState(false);
  const [defaultDashboardTab, setDefaultDashboardTab] = useState<string>('overview');

  useEffect(() => {
    const user = getStoredUser();
    if (user) {
      setCurrentUser(user);
    }
  }, []);

  const handleLogout = () => {
    logoutUser();
    setCurrentUser(null);
    setIsDashboardOpen(false);
  };

  const handleOpenDashboard = (tab: string = 'overview') => {
    setDefaultDashboardTab(tab);
    setIsDashboardOpen(true);
  };

  const scrollToScanner = () => {
    const el = document.getElementById('scanner');
    if (el) {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  // If unauthenticated: Require login / registration first
  if (!currentUser) {
    return <AuthGate onAuthenticated={(user) => setCurrentUser(user)} />;
  }

  return (
    <div className="min-h-screen bg-[#080B20] text-white flex flex-col font-sans selection:bg-[#3478FF]/30 selection:text-white">
      {/* Top Navbar */}
      <Navbar
        onOpenDashboard={handleOpenDashboard}
        onScrollToScanner={scrollToScanner}
        currentUser={currentUser}
        onLogout={handleLogout}
      />

      {/* Main Content */}
      <main className="flex-1">
        {/* Hero Section */}
        <HeroSection
          onScrollToScanner={scrollToScanner}
          onOpenDashboard={() => handleOpenDashboard('overview')}
        />

        {/* 3 Hero Bottom Feature Blocks */}
        <FeatureBlocks />

        {/* Section A: The Problem */}
        <ProblemSection />

        {/* Section B: How PipelineGuard Works (Horizontal Workflow) */}
        <WorkflowSection />

        {/* Section C: Six Layers of Protection */}
        <ProtectionLayers
          onOpenDashboard={() => handleOpenDashboard('overview')}
        />

        {/* Section D: Live GitHub Repository URL Scanner */}
        <RepoScannerSection />

        {/* Section E: Terminal Developer Commit Protection */}
        <TerminalDemoSection />
      </main>

      {/* Section F: Final CTA & Footer */}
      <Footer
        onScrollToScanner={scrollToScanner}
        onOpenDashboard={() => handleOpenDashboard('overview')}
      />

      {/* Full SaaS DevSecOps Security Dashboard Modal */}
      <DashboardModal
        isOpen={isDashboardOpen}
        onClose={() => setIsDashboardOpen(false)}
        currentUser={currentUser}
        onLogout={handleLogout}
      />
    </div>
  );
};

export default App;
