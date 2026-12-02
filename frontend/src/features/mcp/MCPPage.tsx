import React, { useState, useEffect } from 'react';
import {
  Boxes,
  Play,
  CheckCircle2,
  AlertTriangle,
  Lock,
  Shield,
  Activity,
  Code,
  Check,
  RefreshCw,
  Terminal,
} from 'lucide-react';
import { mcpApi } from '../../services/api';
import { MCPTool } from '../../types';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const MCPPage: React.FC = () => {
  const { toast } = useToast();
  const [tools, setTools] = useState<MCPTool[]>([]);
  const [selectedTool, setSelectedTool] = useState<MCPTool | null>(null);
  const [dryRun, setDryRun] = useState(true);
  const [toolArgs, setToolArgs] = useState('{\n  "hostname": "WKSTN-FIN-042.corp.local"\n}');
  const [execResult, setExecResult] = useState<any>(null);
  const [executing, setExecuting] = useState(false);
  const [loading, setLoading] = useState(true);

  const fetchTools = async (isManual = false) => {
    try {
      setLoading(true);
      const data = await mcpApi.listTools();
      setTools(data || []);
      if (data && data.length > 0 && !selectedTool) {
        setSelectedTool(data[4] || data[0]);
      }
      if (isManual) {
        toast('MCP Tool catalog refreshed', 'success');
      }
    } catch (err) {
      console.error('Failed to load MCP tools:', err);
      toast('Failed to load Model Context Protocol tools', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchTools();
  }, []);

  const handleExecuteTool = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedTool) return;

    try {
      setExecuting(true);
      setExecResult(null);
      let parsedArgs = {};
      try {
        parsedArgs = JSON.parse(toolArgs);
      } catch (e) {
        toast('Invalid JSON in arguments field', 'warning');
        return;
      }

      const res = await mcpApi.executeTool(selectedTool.name, parsedArgs, dryRun);
      setExecResult(res);
      toast(
        dryRun
          ? `Dry-run execution verified for ${selectedTool.name}!`
          : `Tool ${selectedTool.name} executed successfully!`,
        'success'
      );
    } catch (err: any) {
      console.error('Execution failed:', err);
      const msg = err.response?.data?.detail || 'Tool execution rejected by policy guardrails.';
      toast(msg, 'error');
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Boxes}
        title="Model Context Protocol (MCP) Tool Registry"
        subtitle="Authorized cybersecurity tools exposed to autonomous LangGraph agents with parameter schema validation and dry-run safety gates."
        badge={`${tools.length} Registered Tools`}
        actions={
          <button
            onClick={() => fetchTools(true)}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh MCP</span>
          </button>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Tools List */}
        <div className="lg:col-span-5 space-y-3">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">Authorized Tool Catalog</h3>

          <div className="space-y-2.5">
            {tools.map((tool) => (
              <div
                key={tool.name}
                onClick={() => {
                  setSelectedTool(tool);
                  if (tool.name === 'isolate_endpoint') setToolArgs('{\n  "hostname": "WKSTN-FIN-042.corp.local"\n}');
                  else if (tool.name === 'block_ip_address') setToolArgs('{\n  "ip_address": "198.51.100.42"\n}');
                  else setToolArgs('{\n  "asset_identifier": "SRV-DC-01.corp.local"\n}');
                }}
                className={`p-4 rounded-xl border transition-all cursor-pointer ${
                  selectedTool?.name === tool.name
                    ? 'bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/40 border-cyan-600 shadow-md shadow-cyan-950/30'
                    : 'bg-slate-900/80 border-slate-800/80 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-mono font-bold text-cyan-400">{tool.name}</span>
                  {tool.is_high_impact ? (
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1">
                      <Lock className="w-3 h-3" /> HIGH IMPACT
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300">
                      READ ONLY
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">{tool.description}</p>
                <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-slate-500">
                  <span>Server: {tool.server_name}</span>
                  <span className="text-cyan-400">{tool.requires_approval ? 'Approval Required' : 'Autonomous OK'}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Execution Workbench & Schema Inspection */}
        <div className="lg:col-span-7 space-y-4">
          {selectedTool ? (
            <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-5">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-base font-bold text-white font-mono">{selectedTool.name}</h3>
                  <p className="text-xs text-slate-400 mt-0.5">{selectedTool.description}</p>
                </div>
                <span className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-400">
                  {selectedTool.server_name}
                </span>
              </div>

              {/* JSON Schema Inspection */}
              <div className="space-y-1.5">
                <label className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                  <Code className="w-3.5 h-3.5 text-cyan-400" />
                  Parameter JSON Schema (Type Constraints)
                </label>
                <pre className="p-3 bg-slate-950/80 border border-slate-800 rounded-xl text-[11px] font-mono text-slate-300 overflow-x-auto max-h-36">
                  {JSON.stringify(selectedTool.parameters_schema, null, 2)}
                </pre>
              </div>

              {/* Tool Execution Form */}
              <form onSubmit={handleExecuteTool} className="space-y-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                      Execution Arguments (JSON)
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer text-xs font-mono text-cyan-300">
                      <input
                        type="checkbox"
                        checked={dryRun}
                        onChange={(e) => setDryRun(e.target.checked)}
                        className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
                      />
                      <span>Dry-Run Simulation Mode</span>
                    </label>
                  </div>
                  <textarea
                    value={toolArgs}
                    onChange={(e) => setToolArgs(e.target.value)}
                    rows={4}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs font-mono text-cyan-300 focus:outline-none focus:border-cyan-600 focus:ring-1 focus:ring-cyan-600 shadow-inner"
                  />
                </div>

                <button
                  type="submit"
                  disabled={executing}
                  className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs transition-all shadow-md shadow-cyan-950 disabled:opacity-50 flex items-center justify-center gap-2"
                >
                  <Play className={`w-3.5 h-3.5 ${executing ? 'animate-spin' : ''}`} />
                  <span>{executing ? 'Executing with Guardrails...' : dryRun ? 'Simulate Dry-Run Execution' : 'Execute MCP Tool'}</span>
                </button>
              </form>

              {/* Execution Result Log */}
              {execResult && (
                <div className="space-y-2 pt-2 border-t border-slate-800">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                      Execution Telemetry & State
                    </h4>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                        execResult.status === 'SUCCESS' || execResult.dry_run
                          ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                          : 'bg-rose-950 text-rose-400 border border-rose-800'
                      }`}
                    >
                      {execResult.dry_run ? 'DRY-RUN SIMULATED' : execResult.status}
                    </span>
                  </div>
                  <pre className="p-3 bg-slate-950/90 border border-slate-800 rounded-xl text-[11px] font-mono text-emerald-400 overflow-x-auto max-h-48 leading-relaxed">
                    {JSON.stringify(execResult, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <div className="bg-slate-900/40 border border-slate-800 rounded-2xl p-12 text-center text-slate-500 text-xs">
              Select an MCP tool from the left catalog to inspect parameter schema and run execution tests.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
