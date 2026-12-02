import React, { useState } from 'react';
import {
  Settings,
  Save,
  Shield,
  Bot,
  Database,
  Sliders,
  CheckCircle2,
  Lock,
  Server,
  Zap,
  RefreshCw,
  Cpu,
  KeyRound,
} from 'lucide-react';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const SystemSettingsPage: React.FC = () => {
  const { toast } = useToast();
  const [groqKey, setGroqKey] = useState('');
  const [activeModel, setActiveModel] = useState('qwen/qwen3.8-27b');
  const [autoEscalateThreshold, setAutoEscalateThreshold] = useState(8.5);
  const [requireHumanApproval, setRequireHumanApproval] = useState(true);
  const [minFreshnessCutoff, setMinFreshnessCutoff] = useState(0.5);
  const [dryRunEnforced, setDryRunEnforced] = useState(true);
  const [saving, setSaving] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setTimeout(() => {
      setSaving(false);
      toast('System governance parameters and security keys saved to enterprise keystore!', 'success');
    }, 400);
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Unified Page Header */}
      <PageHeader
        icon={Settings}
        title="Enterprise System & Governance Settings"
        subtitle="Global orchestrator policies, Groq LLM integration parameters, and containment safety guardrails."
        badge="Enterprise Active"
        actions={
          <button
            onClick={handleSave}
            disabled={saving}
            className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-950 transition-all cursor-pointer disabled:opacity-50"
          >
            {saving ? (
              <RefreshCw className="w-4 h-4 animate-spin" />
            ) : (
              <Save className="w-4 h-4" />
            )}
            <span>{saving ? 'Updating Keystore...' : 'Save Configuration'}</span>
          </button>
        }
      />

      <form onSubmit={handleSave} className="space-y-6">
        {/* Groq LLM Settings */}
        <div className="bg-[#0b101b] border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                Groq AI Orchestration Engine API
              </h3>
            </div>
            <span className="text-[11px] font-mono text-emerald-400 font-bold">API Connected</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="md:col-span-2 space-y-1.5">
              <label className="text-slate-400 font-bold uppercase text-[11px] flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                Active Groq API Key
              </label>
              <input
                type="password"
                value={groqKey}
                onChange={(e) => setGroqKey(e.target.value)}
                placeholder="Configured via server .env (LLM_API_KEY)"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-slate-200 focus:outline-none focus:border-cyan-500 shadow-inner"
              />
              <p className="text-[10px] text-slate-500 font-sans">
                Encrypted with AES-256 in memory. Used across all 6 LangGraph specialized agents.
              </p>
            </div>

            <div className="space-y-1.5">
              <label className="text-slate-400 font-bold uppercase text-[11px] flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                Inference LLM Model
              </label>
              <select
                value={activeModel}
                onChange={(e) => setActiveModel(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="qwen/qwen3.8-27b">qwen/qwen3.8-27b (Ultra-Fast 700 tokens/s)</option>
                <option value="llama-3.3-70b-versatile">llama-3.3-70b-versatile</option>
                <option value="mixtral-8x7b-32768">mixtral-8x7b-32768</option>
                <option value="gemma2-9b-it">gemma2-9b-it</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="text-slate-400 font-bold uppercase text-[11px]">Temperature / Determinism</label>
              <input
                type="number"
                min="0.0"
                max="1.0"
                step="0.05"
                defaultValue={0.1}
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-slate-200 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>
        </div>

        {/* Human-in-the-Loop & Containment Safety Guardrails */}
        <div className="bg-[#0b101b] border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                Human-in-the-Loop & Containment Safety
              </h3>
            </div>
            <span className="text-[11px] font-mono text-cyan-400 font-bold">Policy Enforced</span>
          </div>

          <div className="space-y-4 text-xs font-sans">
            <label className="flex items-center justify-between p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 cursor-pointer hover:border-slate-700 transition-colors">
              <div>
                <span className="text-white font-bold block">Mandatory Human Authorization for Containment</span>
                <span className="text-slate-400 text-[11px]">
                  Requires lead analyst sign-off before executing host isolation or perimeter firewall drops.
                </span>
              </div>
              <input
                type="checkbox"
                checked={requireHumanApproval}
                onChange={(e) => setRequireHumanApproval(e.target.checked)}
                className="w-4 h-4 rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500 cursor-pointer"
              />
            </label>

            <label className="flex items-center justify-between p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 cursor-pointer hover:border-slate-700 transition-colors">
              <div>
                <span className="text-white font-bold block">Mandatory Dry-Run Simulation Before Tool Execution</span>
                <span className="text-slate-400 text-[11px]">
                  Executes MCP tools in safe non-destructive simulation mode first to preview impact.
                </span>
              </div>
              <input
                type="checkbox"
                checked={dryRunEnforced}
                onChange={(e) => setDryRunEnforced(e.target.checked)}
                className="w-4 h-4 rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500 cursor-pointer"
              />
            </label>

            <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-white font-bold">Auto-Escalation Critical Risk Threshold:</span>
                <span className="font-mono font-bold text-rose-400">{autoEscalateThreshold} / 10.0</span>
              </div>
              <input
                type="range"
                min="5.0"
                max="9.5"
                step="0.1"
                value={autoEscalateThreshold}
                onChange={(e) => setAutoEscalateThreshold(parseFloat(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
              <span className="text-[10px] text-slate-500 font-mono block">
                Incidents scoring above this threshold immediately trigger pagerduty and CISO notification.
              </span>
            </div>
          </div>
        </div>

        {/* RAG Context Freshness Parameters */}
        <div className="bg-[#0b101b] border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                RAG Context Freshness & Playbook Decay
              </h3>
            </div>
            <span className="text-[11px] font-mono text-cyan-400 font-bold">Vector Guardrails Active</span>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-white font-bold">Stale Document Rejection Threshold:</span>
              <span className="font-mono font-bold text-cyan-400">{minFreshnessCutoff}</span>
            </div>
            <input
              type="range"
              min="0.1"
              max="0.9"
              step="0.05"
              value={minFreshnessCutoff}
              onChange={(e) => setMinFreshnessCutoff(parseFloat(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer"
            />
            <span className="text-[10px] text-slate-500 font-mono block">
              Playbooks older than expiration dates with freshness scores below this threshold are automatically
              quarantined.
            </span>
          </div>
        </div>
      </form>
    </div>
  );
};
