import React, { useState, useEffect } from 'react';
import {
  BarChart3,
  Cpu,
  Clock,
  Server,
  RefreshCw,
  GitBranch,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { observabilityApi } from '../../services/api';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const ObservabilityPage: React.FC = () => {
  const { toast } = useToast();
  const [health, setHealth] = useState<any>(null);
  const [traces, setTraces] = useState<any[]>([]);
  const [metrics, setMetrics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [selectedIncidentFilter, setSelectedIncidentFilter] = useState<string>('ALL');
  const [agentFilter, setAgentFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');

  const fetchObservability = async (isManual = false) => {
    try {
      setLoading(true);
      const [h, t, m] = await Promise.all([
        observabilityApi.getHealth().catch(() => null),
        observabilityApi
          .getTraces({
            incident_id: selectedIncidentFilter !== 'ALL' ? selectedIncidentFilter : undefined,
            agent: agentFilter || undefined,
            status: statusFilter || undefined,
          })
          .catch(() => []),
        observabilityApi.getMetrics().catch(() => null),
      ]);
      setHealth(h);
      setTraces(t || []);
      setMetrics(m);
      if (isManual) {
        toast('Observability metrics and traces refreshed', 'success');
      }
    } catch (err) {
      console.error('Failed to load observability data:', err);
      toast('Failed to load observability telemetry', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchObservability();
  }, [selectedIncidentFilter]);

  const uniqueIncidentIds = Array.from(
    new Set(traces.map((t) => t.incident_id).filter(Boolean))
  );

  const isEmptyMetrics = metrics?.empty_state === true;

  return (
    <div className="space-y-6">
      <PageHeader
        icon={BarChart3}
        title="Centralized Observability & OpenTelemetry Tracing"
        subtitle="Measured multi-agent execution spans, real LLM token usage, cost, and host telemetry."
        badge={health?.model_name ? `Model: ${health.model_name}` : 'Loading telemetry...'}
        actions={
          <button
            onClick={() => fetchObservability(true)}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Metrics</span>
          </button>
        }
      />

      {/* Top Telemetry KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 shadow-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-semibold uppercase tracking-wider">System Status</span>
            <Server className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-xl font-bold text-emerald-400">{health?.status || '--'}</div>
          <p className="text-[11px] text-slate-500 font-mono">
            Uptime: {health?.uptime_seconds !== undefined ? `${health.uptime_seconds}s` : '--'}
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 shadow-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-semibold uppercase tracking-wider">Average Agent Latency</span>
            <Clock className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-xl font-bold text-white">
            {isEmptyMetrics ? 'No data yet' : `${metrics?.latencies_ms?.agent_average_execution ?? 0}ms`}
          </div>
          <p className="text-[11px] text-slate-500 font-mono">
            P50: {metrics?.latencies_ms?.p50_api_latency ?? 0}ms | P95: {metrics?.latencies_ms?.p95_api_latency ?? 0}ms | P99: {metrics?.latencies_ms?.p99_api_latency ?? 0}ms
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 shadow-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-semibold uppercase tracking-wider">Tokens & Cost Today</span>
            <Cpu className="w-4 h-4 text-purple-400" />
          </div>
          <div className="text-xl font-bold text-white">
            {isEmptyMetrics
              ? 'No data yet'
              : `${(metrics?.llm_token_consumption?.total_tokens_today ?? 0).toLocaleString()} toks`}
          </div>
          <p className="text-[11px] text-slate-500 font-mono">
            In: {(metrics?.llm_token_consumption?.prompt_tokens_today ?? 0).toLocaleString()} | Out: {(metrics?.llm_token_consumption?.completion_tokens_today ?? 0).toLocaleString()} | ${(metrics?.llm_token_consumption?.estimated_cost_usd ?? 0).toFixed(4)}
          </p>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 shadow-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-semibold uppercase tracking-wider">Active Inference Model</span>
            <Zap className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-base font-bold text-amber-300 font-mono truncate" title={health?.model_name || ''}>
            {health?.model_name || '--'}
          </div>
          <p className="text-[11px] text-slate-400 font-mono">
            Provider: {health?.llm_provider || '--'} ({health?.llm_mode || '--'})
          </p>
        </div>
      </div>

      {/* Infrastructure Node Health Matrix */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          Core Subsystem Status & Measured Telemetry
        </h3>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs font-mono">
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">Database</span>
            <p className="text-emerald-400 font-bold">{health?.database || '--'}</p>
          </div>
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">RAG Store</span>
            <p className="text-cyan-300 font-bold">{health?.vector_store || '--'}</p>
          </div>
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">Cache</span>
            <p className="text-cyan-300 font-bold">{health?.redis_cache || '--'}</p>
          </div>
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">Active Runs</span>
            <p className="text-emerald-400 font-bold">{health?.active_agent_runs ?? 0} RUNNING</p>
          </div>
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">Error Rate / Retries</span>
            <p className="text-slate-200 font-bold">
              {((metrics?.llm_token_consumption?.error_rate ?? 0) * 100).toFixed(1)}% / {metrics?.llm_token_consumption?.total_retries ?? 0}
            </p>
          </div>
          <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
            <span className="text-[10px] text-slate-500 uppercase">CPU / Memory</span>
            <p className="text-slate-200 font-bold">
              {health?.cpu_load_pct !== undefined ? `${health.cpu_load_pct}% / ${health.memory_usage_mb}MB` : '--'}
            </p>
          </div>
        </div>
      </div>

      {/* Daily Token & Cost Series */}
      {metrics?.daily_series && metrics.daily_series.length > 0 && (
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-3">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Daily LLM Token & Cost Breakdown</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
            {metrics.daily_series.map((d: any) => (
              <div key={d.date} className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between">
                <span className="text-cyan-300">{d.date}</span>
                <span className="text-slate-300">{d.calls} calls · {d.tokens.toLocaleString()} toks</span>
                <span className="text-emerald-400">${Number(d.cost_usd || 0).toFixed(4)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Distributed Traces Waterfall */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-cyan-400" />
              Recorded Agent Execution Traces
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Stored per-incident agent steps, LLM tokens, and executed tools.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <select
              value={selectedIncidentFilter}
              onChange={(e) => setSelectedIncidentFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-cyan-300 font-mono"
            >
              <option value="ALL">All Incidents ({traces.length})</option>
              {uniqueIncidentIds.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
            <input
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value)}
              placeholder="Filter agent..."
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 font-mono w-32"
            />
            <input
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              placeholder="Status..."
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 font-mono w-24"
            />
            <button
              onClick={() => fetchObservability(false)}
              className="px-2.5 py-1 rounded-lg bg-cyan-950 border border-cyan-800 text-xs text-cyan-300 font-mono"
            >
              Apply
            </button>
          </div>
        </div>

        <div className="space-y-4">
          {traces.length > 0 ? (
            traces.map((trace, idx) => (
              <div key={idx} className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-mono font-bold text-cyan-400">Trace: {trace.trace_id}</span>
                      {trace.incident_id && (
                        <span className="px-1.5 py-0.5 rounded text-[9px] bg-slate-800 text-slate-300 font-mono">
                          {trace.incident_id}
                        </span>
                      )}
                    </div>
                    <h4 className="text-xs font-bold text-white mt-0.5">{trace.operation}</h4>
                  </div>
                  <div className="flex items-center gap-3 text-xs font-mono">
                    <span className="text-purple-300 text-[11px]">{trace.total_tokens || 0} tokens</span>
                    <span className="text-slate-400">{trace.service}</span>
                    <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 font-bold border border-emerald-800">
                      {trace.duration_ms}ms
                    </span>
                  </div>
                </div>

                <div className="space-y-2 pt-1 font-mono text-xs">
                  {(trace.spans || []).map((sp: any, i: number) => {
                    const widthPercent = Math.max(8, Math.min(100, (sp.duration_ms / Math.max(1, trace.duration_ms)) * 100));
                    return (
                      <div key={i} className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] text-slate-400">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="text-slate-300 font-semibold">{sp.name}</span>
                            {sp.model && (
                              <span className="text-[10px] px-1 rounded bg-slate-900 border border-slate-800 text-amber-300">
                                {sp.model}
                              </span>
                            )}
                            {sp.tool_calls && sp.tool_calls.length > 0 && (
                              <span className="text-[9px] px-1 rounded bg-slate-900 border border-slate-800 text-cyan-400">
                                tools: {sp.tool_calls.join(', ')}
                              </span>
                            )}
                          </div>
                          <span>
                            {sp.duration_ms}ms {sp.tokens > 0 ? `• ${sp.tokens} toks` : ''}
                          </span>
                        </div>
                        <div className="w-full bg-slate-900 rounded-full h-1.5 overflow-hidden">
                          <div
                            className="bg-gradient-to-r from-cyan-500 to-blue-500 h-1.5 rounded-full"
                            style={{ width: `${widthPercent}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ))
          ) : (
            <div className="p-8 text-center text-slate-500 text-xs">
              No data yet. Trigger an incident pipeline to record live agent execution traces.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
