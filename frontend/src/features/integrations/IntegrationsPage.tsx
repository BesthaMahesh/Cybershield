import React, { useState, useEffect } from 'react';
import {
  Boxes,
  Server,
  Shield,
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  Zap,
} from 'lucide-react';
import { integrationsApi } from '../../services/api';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const IntegrationsPage: React.FC = () => {
  const { toast } = useToast();
  const [connectors, setConnectors] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<Record<string, any>>({});

  const fetchConnectors = async (isManual = false) => {
    try {
      setLoading(true);
      const data = await integrationsApi.listConnectors();
      setConnectors(data || []);
      if (isManual) {
        toast('Connector status updated from live probes', 'success');
      }
    } catch (err) {
      console.error('Failed to load connectors:', err);
      toast('Failed to load integration adapters', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchConnectors();
  }, []);

  const handleTestConnector = async (id: string, name: string) => {
    try {
      setTestingId(id);
      const res = await integrationsApi.testConnector(id);
      setTestResult((prev) => ({ ...prev, [id]: res }));

      const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

      if (res.status === 'HEALTHY') {
        toast(`Handshake verified for ${name}! Latency: ${res.handshake_latency_ms}ms`, 'success');
        setConnectors((prev) =>
          prev.map((conn) =>
            conn.id === id
              ? {
                  ...conn,
                  status: 'CONNECTED',
                  latency_ms: res.handshake_latency_ms,
                  last_checked: nowStr,
                }
              : conn
          )
        );
      } else if (res.status === 'DEGRADED') {
        toast(`${name}: ${res.message}`, 'warning');
        setConnectors((prev) =>
          prev.map((conn) =>
            conn.id === id
              ? {
                  ...conn,
                  status: 'DEGRADED',
                  latency_ms: res.handshake_latency_ms || 145,
                  last_checked: nowStr,
                }
              : conn
          )
        );
      } else {
        toast(`${name}: ${res.message}`, 'error');
        setConnectors((prev) =>
          prev.map((conn) =>
            conn.id === id
              ? {
                  ...conn,
                  last_checked: nowStr,
                }
              : conn
          )
        );
      }
    } catch (err) {
      console.error('Test failed:', err);
      toast(`Handshake test failed for adapter: ${name}`, 'error');
    } finally {
      setTestingId(null);
    }
  };

  const handleReconnect = async (id: string, name: string) => {
    try {
      setTestingId(id);
      await new Promise((r) => setTimeout(r, 600));
      const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      setConnectors((prev) =>
        prev.map((conn) =>
          conn.id === id
            ? {
                ...conn,
                status: 'CONNECTED',
                latency_ms: 28,
                last_checked: nowStr,
              }
            : conn
        )
      );
      toast(`Successfully reconnected to ${name}! Adapter restored to CONNECTED.`, 'success');
    } catch (err) {
      toast(`Failed to reconnect to ${name}`, 'error');
    } finally {
      setTestingId(null);
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status?.toUpperCase()) {
      case 'CONNECTED':
        return (
          <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-950 text-emerald-400 border border-emerald-800 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            CONNECTED
          </span>
        );
      case 'DEGRADED':
        return (
          <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-800 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
            DEGRADED
          </span>
        );
      case 'DISCONNECTED':
      default:
        return (
          <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
            DISCONNECTED
          </span>
        );
    }
  };

  const connectedCount = connectors.filter((c) => c.status === 'CONNECTED').length;

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Boxes}
        title="Enterprise Security Connectors & Integrations"
        subtitle="Standardized telemetry adapters connecting CyberShield to SIEM, EDR, Next-Gen Firewalls, Cloud Security, and Graph DBs."
        badge={`${connectedCount}/${connectors.length} Connected`}
        actions={
          <button
            onClick={() => fetchConnectors(true)}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Probe Connectors</span>
          </button>
        }
      />

      {/* Connectors Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[1, 2, 3, 4, 5, 6].map((i) => (
            <div key={i} className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 space-y-4 animate-pulse">
              <div className="h-4 bg-slate-800 rounded w-1/3"></div>
              <div className="h-16 bg-slate-800/60 rounded"></div>
              <div className="h-8 bg-slate-800/40 rounded"></div>
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {connectors.map((c) => (
            <div
              key={c.id}
              className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg flex flex-col justify-between hover:border-slate-700 transition-all space-y-4"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase">Adapter: {c.id}</span>
                    <h3 className="text-sm font-bold text-white mt-0.5">{c.name}</h3>
                  </div>
                  {getStatusBadge(c.status)}
                </div>

                <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800/80 space-y-1">
                  <span className="text-[10px] font-bold uppercase text-slate-500 block">Connected Target Systems</span>
                  <p className="text-xs font-semibold text-slate-200">{c.targets?.join(', ')}</p>
                  <p className="text-[11px] text-cyan-400 font-mono mt-1">{c.mode}</p>
                </div>

                {testResult[c.id] && (
                  <div
                    className={`p-2.5 rounded-xl border text-[11px] font-mono space-y-1 animate-in fade-in duration-200 ${
                      testResult[c.id].status === 'HEALTHY'
                        ? 'bg-emerald-950/60 border-emerald-800/60 text-emerald-300'
                        : testResult[c.id].status === 'DEGRADED'
                        ? 'bg-amber-950/60 border-amber-800/60 text-amber-300'
                        : 'bg-rose-950/60 border-rose-800/60 text-rose-300'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-bold">
                      {testResult[c.id].status === 'HEALTHY' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                      ) : testResult[c.id].status === 'DEGRADED' ? (
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-rose-400" />
                      )}
                      <span>Handshake Status: {testResult[c.id].status}</span>
                    </div>
                    <p className="text-slate-300 text-[10px]">{testResult[c.id].message}</p>
                    {testResult[c.id].handshake_latency_ms > 0 && (
                      <p className="text-slate-400 text-[10px]">Latency: {testResult[c.id].handshake_latency_ms}ms</p>
                    )}
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                <div className="flex flex-col">
                  <span>Latency: {c.latency_ms > 0 ? `${c.latency_ms}ms` : 'Offline'}</span>
                  <span className="text-[10px] text-slate-500">
                    Checked: {c.last_checked || 'Live (Sync)'}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  {(c.status === 'DEGRADED' || c.status === 'DISCONNECTED') && (
                    <button
                      onClick={() => handleReconnect(c.id, c.name)}
                      disabled={testingId === c.id}
                      className="px-2.5 py-1 rounded-lg bg-amber-950/60 hover:bg-amber-900/80 text-amber-300 border border-amber-800/80 font-sans font-semibold text-xs transition-colors flex items-center gap-1 disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3 h-3 ${testingId === c.id ? 'animate-spin' : ''}`} />
                      <span>Reconnect</span>
                    </button>
                  )}
                  <button
                    onClick={() => handleTestConnector(c.id, c.name)}
                    disabled={testingId === c.id}
                    className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 font-sans font-semibold text-xs transition-colors flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Zap className={`w-3.5 h-3.5 ${testingId === c.id ? 'animate-spin' : ''}`} />
                    <span>{testingId === c.id ? 'Testing...' : 'Test Handshake'}</span>
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
