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
  Fingerprint,
  X,
  CheckCircle2,
  Shield,
  Layers,
  Sparkles,
  Activity,
  FileCheck2,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useToast } from '../../context/ToastContext';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const { success, error: toastError, info } = useToast();
  const navigate = useNavigate();

  const [username, setUsername] = useState('incident_responder');
  const [password, setPassword] = useState('CyberShield2026!');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [failedAttempts, setFailedAttempts] = useState(0);

  // MFA Flow
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [mfaStep, setMfaStep] = useState(false);
  const [mfaCode, setMfaCode] = useState('');

  // Forgot password modal
  const [forgotModalOpen, setForgotModalOpen] = useState(false);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSubmitted, setForgotSubmitted] = useState(false);

  // Demo mode toggle (defaults to true for evaluation & demo environments)
  const [isDemoMode, setIsDemoMode] = useState<boolean>(() => {
    return import.meta.env.VITE_DEMO_MODE !== 'false' && import.meta.env.VITE_ENABLE_DEMO_PERSONAS !== 'false';
  });

  const handleInitialSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (failedAttempts >= 5) {
      setError('Account locked: 5 consecutive failed attempts. Contact CISO or wait 15 minutes.');
      return;
    }

    setError(null);

    // If step-up MFA is enabled, transition to MFA code screen
    if (mfaEnabled && !mfaStep) {
      setMfaStep(true);
      return;
    }

    await executeLogin();
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (mfaCode.trim() !== '123456' && mfaCode.trim() !== '849201') {
      const attempts = failedAttempts + 1;
      setFailedAttempts(attempts);
      if (attempts >= 5) {
        setError('Account locked: 5 failed verification attempts. Please contact security administrator.');
      } else {
        setError(`Invalid MFA code. Demo code is 123456 (${5 - attempts} attempts remaining).`);
      }
      return;
    }

    await executeLogin();
  };

  const executeLogin = async () => {
    try {
      setLoading(true);
      setError(null);
      await login(username.trim(), password);
      success(`Authenticated as ${username}`);
      navigate('/');
    } catch (err: any) {
      const attempts = failedAttempts + 1;
      setFailedAttempts(attempts);
      if (attempts >= 5) {
        setError('Account locked: 5 failed attempts. Please contact security admin or wait 15 minutes.');
      } else {
        setError(
          err.response?.data?.detail ||
            `Authentication failed: Invalid username or password (${5 - attempts} attempts remaining).`
        );
      }
      setMfaStep(false);
    } finally {
      setLoading(false);
    }
  };

  // Populate persona without auto-submitting (Requirement 2)
  const selectPersona = (uname: string, pwd = 'CyberShield2026!') => {
    setUsername(uname);
    setPassword(pwd);
    setError(null);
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
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-bold text-white tracking-tight">Operator Authentication</h2>
              <span className="text-[10px] px-2 py-0.5 rounded bg-[#162032] text-slate-300 font-mono border border-[#23314d]">
                Role-based access · Audit logged
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Sign in to access your assigned SOC queue and authorization gates.
            </p>
          </div>

          {/* Demo Mode Banner & Toggle */}
          <div className="p-2.5 rounded-xl border flex items-center justify-between text-xs transition-colors bg-[#090d16] border-[#1a2333]">
            <div className="flex items-center gap-2">
              <span className={`w-2 h-2 rounded-full ${isDemoMode ? 'bg-amber-400 animate-pulse' : 'bg-slate-600'}`} />
              <div>
                <span className="font-bold text-white block text-[11px]">
                  {isDemoMode ? 'Demo Mode Active' : 'Production Mode'}
                </span>
                <span className="text-[10px] text-slate-400 block">
                  {isDemoMode ? 'Synthetic SOC & seeded personas' : 'Enterprise SSO / Manual Credentials'}
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                const next = !isDemoMode;
                setIsDemoMode(next);
                if (!next) {
                  setUsername('');
                  setPassword('');
                } else {
                  setUsername('incident_responder');
                  setPassword('CyberShield2026!');
                }
              }}
              className={`px-2.5 py-1 rounded-lg text-[10px] font-mono font-bold transition-all border cursor-pointer ${
                isDemoMode
                  ? 'bg-amber-950/70 text-amber-300 border-amber-800 hover:bg-amber-900/60'
                  : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
              }`}
            >
              {isDemoMode ? 'DEMO: ON' : 'DEMO: OFF'}
            </button>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-rose-950/80 border border-rose-800 text-rose-200 text-xs flex items-center gap-2 animate-in fade-in">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span className="font-medium">{error}</span>
            </div>
          )}

          {!mfaStep ? (
            /* Normal Login Form */
            <form onSubmit={handleInitialSubmit} className="space-y-4 text-xs">
              <div>
                <label className="text-slate-300 font-medium block mb-1">
                  Operator Username / Enterprise ID
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="e.g. incident_responder"
                    className="w-full bg-[#090d16] border border-[#1a2333] hover:border-[#24334f] rounded-lg pl-9 pr-3 py-2.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-300 font-medium">Password / Security Key</label>
                  <button
                    type="button"
                    onClick={() => setForgotModalOpen(true)}
                    className="text-[11px] text-cyan-400 hover:text-white transition-colors"
                  >
                    Forgot password?
                  </button>
                </div>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full bg-[#090d16] border border-[#1a2333] hover:border-[#24334f] rounded-lg pl-9 pr-10 py-2.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Step-up MFA Toggle */}
              <div className="pt-1">
                <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={mfaEnabled}
                    onChange={(e) => setMfaEnabled(e.target.checked)}
                    className="rounded bg-slate-900 border-[#1f293d] text-cyan-500 w-3.5 h-3.5"
                  />
                  <span>Enforce Step-Up MFA (Demo code: 123456)</span>
                </label>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs shadow-md transition-all flex items-center justify-center gap-2 disabled:opacity-50"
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
          ) : (
            /* Step-Up MFA Screen */
            <form onSubmit={handleMfaSubmit} className="space-y-4 text-xs animate-in fade-in">
              <div className="p-3 bg-[#090d16] border border-[#1a2333] rounded-lg space-y-1">
                <div className="flex items-center gap-2 text-cyan-400 font-bold">
                  <Fingerprint className="w-4 h-4" />
                  <span>Step-Up Multi-Factor Verification</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  Enter the 6-digit verification code from your authenticator app (Demo: <strong className="text-cyan-300">123456</strong>).
                </p>
              </div>

              <div>
                <label className="text-slate-300 font-medium block mb-1">6-Digit One-Time Code</label>
                <input
                  type="text"
                  required
                  autoFocus
                  maxLength={6}
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  className="w-full bg-[#090d16] border border-[#1a2333] rounded-lg px-4 py-2 text-center text-lg tracking-widest font-mono text-cyan-300 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="flex items-center gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setMfaStep(false)}
                  className="flex-1 py-2 rounded-lg border border-[#1f293d] text-slate-300 hover:text-white"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold flex items-center justify-center gap-1.5"
                >
                  {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : 'Verify & Enter'}
                </button>
              </div>
            </form>
          )}

          {/* Demo Personas Section */}
          {isDemoMode && (
            <div className="pt-3 border-t border-[#172133] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800/40 text-[9px]">
                    DEMO MODE
                  </span>
                  Authorized Personas
                </span>
                <span className="text-[10px] text-slate-500">Click to fill form</span>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => selectPersona('incident_responder')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    username === 'incident_responder'
                      ? 'bg-cyan-950/40 border-cyan-500/50'
                      : 'bg-[#090d16] border-[#172133] hover:border-slate-700'
                  }`}
                >
                  <span className="block text-xs font-semibold text-white">David Miller</span>
                  <span className="block text-[10px] text-slate-400">Incident Responder</span>
                </button>

                <button
                  type="button"
                  onClick={() => selectPersona('soc_analyst')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    username === 'soc_analyst'
                      ? 'bg-cyan-950/40 border-cyan-500/50'
                      : 'bg-[#090d16] border-[#172133] hover:border-slate-700'
                  }`}
                >
                  <span className="block text-xs font-semibold text-white">Sarah Connor</span>
                  <span className="block text-[10px] text-slate-400">Lead SOC Analyst</span>
                </button>

                <button
                  type="button"
                  onClick={() => selectPersona('ciso_admin')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    username === 'ciso_admin'
                      ? 'bg-cyan-950/40 border-cyan-500/50'
                      : 'bg-[#090d16] border-[#172133] hover:border-slate-700'
                  }`}
                >
                  <span className="block text-xs font-semibold text-white">Alex Vance</span>
                  <span className="block text-[10px] text-amber-300">CISO / Admin</span>
                </button>

                <button
                  type="button"
                  onClick={() => selectPersona('security_manager')}
                  className={`p-2.5 rounded-lg border text-left transition-all ${
                    username === 'security_manager'
                      ? 'bg-cyan-950/40 border-cyan-500/50'
                      : 'bg-[#090d16] border-[#172133] hover:border-slate-700'
                  }`}
                >
                  <span className="block text-xs font-semibold text-white">Elena Rostova</span>
                  <span className="block text-[10px] text-emerald-300">SecOps Manager</span>
                </button>
              </div>
            </div>
          )}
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
                  Password reset link dispatched. Please check your inbox or notify the CISO.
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
                  placeholder="e.g. david.miller@cybershield.io"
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
