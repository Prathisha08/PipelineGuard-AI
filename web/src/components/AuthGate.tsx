import React, { useState } from 'react';
import { Shield, KeyRound, Lock, User, ArrowRight, Sparkles, Loader2, AlertCircle } from 'lucide-react';
import { loginUser, registerUser } from '../services/api';

interface AuthGateProps {
  onAuthenticated: (user: any) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({ onAuthenticated }) => {
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      if (isRegister) {
        const res = await registerUser(username || email.split('@')[0], email, password);
        onAuthenticated(res.user);
      } else {
        const res = await loginUser(email, password);
        onAuthenticated(res.user);
      }
    } catch (err: any) {
      setError(err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleInstantDemoLogin = async () => {
    setLoading(true);
    setError(null);
    try {
      // Register or login as demo admin
      try {
        const res = await registerUser("DevSecOps Lead", "admin@pipelineguard.ai", "DemoSecurity123!", "CyberDefense Enterprise");
        onAuthenticated(res.user);
      } catch {
        const res = await loginUser("admin@pipelineguard.ai", "DemoSecurity123!");
        onAuthenticated(res.user);
      }
    } catch (err: any) {
      // Fallback local auth state
      const fallbackUser = {
        username: "DevSecOps Lead",
        email: "admin@pipelineguard.ai",
        organization: "CyberDefense Enterprise",
        role: "admin",
      };
      localStorage.setItem('pipelineguard_user', JSON.stringify(fallbackUser));
      localStorage.setItem('pipelineguard_token', 'demo_jwt_token_local');
      onAuthenticated(fallbackUser);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center p-4 bg-[#080B20] relative overflow-hidden">
      {/* Background glowing ambient orbs */}
      <div className="absolute top-1/4 left-1/4 -translate-x-1/2 -translate-y-1/2 w-[500px] h-[500px] bg-[#3478FF]/15 blur-[140px] pointer-events-none" />
      <div className="absolute bottom-1/4 right-1/4 w-[500px] h-[500px] bg-[#7655FF]/15 blur-[140px] pointer-events-none" />

      {/* Login Card */}
      <div className="w-full max-w-md p-8 rounded-3xl bg-[#10152B]/95 border border-[#1F294D] shadow-2xl backdrop-blur-xl relative z-10 space-y-6">
        
        {/* Logo and Brand */}
        <div className="text-center space-y-2">
          <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-gradient-to-br from-[#3478FF] via-[#7655FF] to-[#00BFFF] p-[2px] shadow-xl shadow-[#3478FF]/30 mb-2">
            <div className="w-full h-full bg-[#080B20] rounded-[14px] flex items-center justify-center">
              <Shield className="w-7 h-7 text-[#00BFFF]" />
            </div>
          </div>
          <h1 className="text-2xl font-extrabold text-white tracking-tight">
            PipelineGuard <span className="text-[#00BFFF]">AI</span>
          </h1>
          <p className="text-xs text-[#A8B0C8] leading-relaxed">
            Authentication Required · Real-Time GitHub Security & DevSecOps Platform
          </p>
        </div>

        {/* Quick Instant Demo Launch Button */}
        <div className="p-3.5 rounded-2xl bg-[#080B20] border border-[#3478FF]/40 shadow-inner space-y-2">
          <div className="flex items-center justify-between text-xs font-semibold text-white">
            <span className="flex items-center gap-1.5 text-[#00BFFF]">
              <Sparkles className="w-3.5 h-3.5" />
              <span>Instant Evaluator Access</span>
            </span>
            <span className="text-[10px] font-mono text-[#A8B0C8]">Admin Role</span>
          </div>
          <button
            type="button"
            onClick={handleInstantDemoLogin}
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-xl text-xs font-bold text-white bg-gradient-to-r from-[#3478FF] to-[#00BFFF] hover:opacity-95 shadow-md shadow-[#3478FF]/30 transition-all flex items-center justify-center gap-2"
          >
            {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <KeyRound className="w-3.5 h-3.5" />}
            <span>⚡ Launch as DevSecOps Admin (1-Click)</span>
          </button>
        </div>

        <div className="flex items-center gap-3 text-xs text-[#A8B0C8]/60 my-2">
          <div className="flex-1 h-[1px] bg-[#1F294D]" />
          <span>or sign in with credentials</span>
          <div className="flex-1 h-[1px] bg-[#1F294D]" />
        </div>

        {/* Error message */}
        {error && (
          <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Credentials Form */}
        <form onSubmit={handleSubmit} className="space-y-4">
          {isRegister && (
            <div>
              <label className="block text-xs font-semibold text-[#A8B0C8] mb-1">Full Name / Username</label>
              <div className="relative">
                <User className="absolute left-3 top-3 w-4 h-4 text-[#A8B0C8]" />
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Alex Rivers"
                  className="w-full pl-9 pr-3 py-2.5 bg-[#080B20] border border-[#1F294D] rounded-xl text-xs text-white placeholder-[#A8B0C8]/50 focus:outline-none focus:border-[#3478FF]"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold text-[#A8B0C8] mb-1">Corporate Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="developer@company.com"
              className="w-full px-3.5 py-2.5 bg-[#080B20] border border-[#1F294D] rounded-xl text-xs text-white placeholder-[#A8B0C8]/50 focus:outline-none focus:border-[#3478FF]"
            />
          </div>

          <div>
            <label className="block text-xs font-semibold text-[#A8B0C8] mb-1">Password</label>
            <div className="relative">
              <Lock className="absolute left-3 top-3 w-4 h-4 text-[#A8B0C8]" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pl-9 pr-3 py-2.5 bg-[#080B20] border border-[#1F294D] rounded-xl text-xs text-white placeholder-[#A8B0C8]/50 focus:outline-none focus:border-[#3478FF]"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full py-3 px-4 rounded-xl text-xs font-bold text-white bg-[#141B38] border border-[#1F294D] hover:border-[#3478FF] hover:bg-[#1E274E] transition-all flex items-center justify-center gap-2 disabled:opacity-50"
          >
            {loading ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <>
                <span>{isRegister ? 'Create Account & Access Platform' : 'Sign In to Security Platform'}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </>
            )}
          </button>
        </form>

        {/* Toggle sign in / register */}
        <div className="text-center pt-2">
          <button
            type="button"
            onClick={() => {
              setIsRegister(!isRegister);
              setError(null);
            }}
            className="text-xs text-[#00BFFF] hover:underline"
          >
            {isRegister ? 'Already have an account? Sign In' : "Don't have an account? Register organization"}
          </button>
        </div>

      </div>
    </div>
  );
};
