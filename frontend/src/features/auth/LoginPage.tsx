import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldCheck,
  Lock,
  User,
  ArrowRight,
  AlertTriangle,
  RefreshCw,
  Eye,
  EyeOff,
  KeyRound,
  X,
  CheckCircle2,
  Layers,
  Activity,
  FileCheck2,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const { success, info } = useToast();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [failedAttempts, setFailedAttempts] = useState(0);

  // Forgot password modal
  const [forgotModalOpen, setForgotModalOpen] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSubmitted, setForgotSubmitted] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (failedAttempts >= 5) {
      setError('Account locked: 5 consecutive failed attempts. Contact CISO or wait 15 minutes.');
      return;
    }

    setError(null);
    const trimmedUsername = username.trim();
    if (!trimmedUsername || !password) {
      setError('Invalid username or password');
      return;
    }

    try {
      setLoading(true);
      await login(trimmedUsername, password);
      setFailedAttempts(0);
      success(`Authenticated as ${trimmedUsername}`);
      navigate('/');
    } catch (err: any) {
      const status = err.response?.status;
      const detail = err.response?.data?.detail;

      if (!err.response) {
        setError('Cannot reach backend server (network or CORS blocked). Check Render FRONTEND_URL and Vercel VITE_API_URL.');
      } else if (status === 404 || status === 405) {
        setError('API endpoint not found on this origin. Set VITE_API_URL in Vercel and redeploy the frontend.');
      } else if (status === 403 || status === 429) {
        setError(detail || 'Authentication rejected.');
      } else if (status === 423) {
        setFailedAttempts(5);
        setError(detail || 'Account locked: 5 failed attempts. Please contact security admin or wait 15 minutes.');
      } else {
        const attempts = failedAttempts + 1;
        setFailedAttempts(attempts);
        if (attempts >= 5) {
          setError('Account locked: 5 failed attempts. Please contact security admin or wait 15 minutes.');
        } else {
          setError('Invalid username or password');
        }
      }
    } finally {
      setLoading(false);
    }
  };

  const handleForgotPassword = (e: React.FormEvent) => {
    e.preventDefault();
    setForgotSubmitted(true);
    info(`Security reset instructions dispatched for ${forgotEmail || 'operator'}`);
    setTimeout(() => {
      setForgotModalOpen(false);
      setForgotSubmitted(false);
      setForgotEmail('');
    }, 2000);
  };

  return (
    <div className="min-h-screen w-screen bg-[#070a12] flex flex-col md:flex-row font-sans text-slate-100 overflow-hidden">
      {/* Left Column: Brand Hero & Value Pillars */}
      <div className="hidden md:flex md:w-1/2 bg-gradient-to-br from-[#0a1120] via-[#070a12] to-[#04060a] p-12 flex-col justify-between border-r border-[#151e30] relative overflow-hidden">
        {/* Glow Effects */}
        <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-cyan-600/10 rounded-full blur-[120px] pointer-events-none" />
        <div className="absolute bottom-1/4 right-1/4 w-96 h-96 bg-blue-600/10 rounded-full blur-[120px] pointer-events-none" />

        <div className="relative z-10">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-[#141d2e] border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-lg shadow-cyan-950/50">
              <ShieldCheck className="w-6 h-6 stroke-[2.2]" />
            </div>
            <div>
              <span className="text-xl font-bold tracking-tight text-white font-sans">CyberShield</span>
              <span className="ml-2 text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800/50 uppercase">
                Enterprise SOC
              </span>
            </div>
          </div>

          <div className="mt-16 space-y-4 max-w-lg">
            <h2 className="text-3xl lg:text-4xl font-extrabold text-white tracking-tight leading-tight">
              Autonomous Multi-Agent Incident Command Center
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Orchestrating specialized LLM agents across telemetry ingestion, deep forensic investigation,
              and human-gated containment actions with full audit traceability.
            </p>
          </div>
        </div>

        {/* 4 Value Pillars */}
        <div className="grid grid-cols-2 gap-4 relative z-10 max-w-lg my-8">
          <div className="p-4 rounded-xl bg-[#0c1322]/80 border border-[#1a2538] space-y-1.5 backdrop-blur-sm">
            <div className="flex items-center gap-2 text-cyan-400 font-semibold text-xs">
              <Activity className="w-4 h-4" />
              <span>Detect</span>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Real-time IOC correlation across SIEM, IAM and EDR event streams.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-[#0c1322]/80 border border-[#1a2538] space-y-1.5 backdrop-blur-sm">
            <div className="flex items-center gap-2 text-indigo-400 font-semibold text-xs">
              <Layers className="w-4 h-4" />
              <span>Investigate</span>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Autonomous attack graph construction and cross-source evidence timelines.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-[#0c1322]/80 border border-[#1a2538] space-y-1.5 backdrop-blur-sm">
            <div className="flex items-center gap-2 text-amber-400 font-semibold text-xs">
              <Lock className="w-4 h-4" />
              <span>Respond</span>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Targeted containment proposals strictly tailored to indicator type with Dry-Run validation.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-[#0c1322]/80 border border-[#1a2538] space-y-1.5 backdrop-blur-sm">
            <div className="flex items-center gap-2 text-emerald-400 font-semibold text-xs">
              <FileCheck2 className="w-4 h-4" />
              <span>Recover</span>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Automated post-containment verification checks and NIST CSF v2 compliance reports.
            </p>
          </div>
        </div>

        <div className="relative z-10 text-xs text-slate-500 font-mono">
          CyberShield SOC Platform v2.4 · Built on FastAPI + LangGraph + React
        </div>
      </div>

      {/* Right Column: Login Card */}
      <div className="w-full md:w-1/2 flex items-center justify-center p-6 md:p-12 relative">
        <div className="w-full max-w-[440px] bg-[#0d131f] border border-[#1a2333] rounded-2xl p-8 shadow-2xl space-y-6">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2.5 md:hidden mb-3">
              <div className="w-8 h-8 rounded-lg bg-[#141d2e] border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <span className="text-lg font-bold tracking-tight text-white">CyberShield</span>
            </div>
            <h1 className="text-xl font-bold text-white tracking-tight">Operator Authentication</h1>
            <p className="text-xs text-slate-400">
              Sign in to access your assigned SOC queue and authorization gates.
            </p>
          </div>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-rose-950/80 border border-rose-800 text-rose-200 text-xs flex items-center gap-2 animate-in fade-in"
            >
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span className="font-medium">{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4 text-xs">
            <div>
              <label htmlFor="username" className="text-slate-300 font-medium block mb-1.5">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="username"
                  name="username"
                  type="text"
                  required
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter operator username"
                  className="w-full bg-[#090d16] border border-[#1a2333] hover:border-[#24334f] rounded-lg pl-9 pr-3 py-2.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="password" className="text-slate-300 font-medium">
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => setForgotModalOpen(true)}
                  className="text-[11px] text-cyan-400 hover:text-white transition-colors cursor-pointer"
                >
                  Forgot password?
                </button>
              </div>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  className="w-full bg-[#090d16] border border-[#1a2333] hover:border-[#24334f] rounded-lg pl-9 pr-10 py-2.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                />
                <button
                  type="button"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs shadow-md transition-all flex items-center justify-center gap-2 disabled:opacity-50 cursor-pointer disabled:cursor-not-allowed"
            >
              {loading ? (
                <RefreshCw className="w-4 h-4 animate-spin" />
              ) : (
                <>
                  <span>Sign In to Command Center</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </>
              )}
            </button>
          </form>

          <div className="pt-4 border-t border-[#172133] flex items-center justify-center">
            <span className="text-[11px] px-2.5 py-1 rounded bg-[#162032] text-slate-300 font-mono border border-[#23314d]">
              Role-based access · Audit logged
            </span>
          </div>
        </div>
      </div>

      {/* Forgot Password Modal */}
      {forgotModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0d131f] border border-[#172133] rounded-2xl w-full max-w-sm p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-[#172133]">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-bold text-white">Reset Security Key</h3>
              </div>
              <button
                onClick={() => setForgotModalOpen(false)}
                className="text-slate-400 hover:text-white p-1 rounded-lg"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {forgotSubmitted ? (
              <div className="p-4 bg-emerald-950/40 border border-emerald-500/30 rounded-xl text-center space-y-2">
                <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                <p className="text-xs text-emerald-200">
                  Password reset link dispatched. Please check your inbox or notify your security administrator.
                </p>
              </div>
            ) : (
              <form onSubmit={handleForgotPassword} className="space-y-3 text-xs">
                <p className="text-slate-300">
                  Enter your registered enterprise username or corporate email address:
                </p>
                <input
                  type="text"
                  required
                  value={forgotEmail}
                  onChange={(e) => setForgotEmail(e.target.value)}
                  placeholder="operator@organization.com"
                  className="w-full bg-[#090d16] border border-[#172133] rounded-lg px-3 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setForgotModalOpen(false)}
                    className="px-3 py-1.5 rounded-lg border border-[#1f293d] text-slate-300 hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-cyan-600 text-white font-medium hover:bg-cyan-500"
                  >
                    Dispatch Reset
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
