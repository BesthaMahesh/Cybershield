import React, { useState, useEffect } from 'react';
import { Cpu, Play, RefreshCw } from 'lucide-react';
import { evaluationApi } from '../../services/api';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';
import { useAuth } from '../../context/AuthContext';

export const EvaluationPage: React.FC = () => {
  const { toast } = useToast();
  const { user } = useAuth();
  const [evalData, setEvalData] = useState<any | null>(null);
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);

  const isAdmin = (user?.role || '').toLowerCase() === 'ciso_admin' || (user?.role || '').toLowerCase() === 'admin';

  const fetchSummary = async (isManual = false) => {
    try {
      setLoading(true);
      const data = await evaluationApi.getSummary();
      setEvalData(data);
      if (isManual) toast('Evaluation status refreshed', 'success');
    } catch (err) {
      console.error('Failed to load evaluation summary:', err);
      toast('Failed to load evaluation metrics', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSummary();
  }, []);

  const handleRunEvaluation = async () => {
    try {
      setEvaluating(true);
      toast('Running real pipeline evaluation over labeled dataset...', 'info');
      const res = await evaluationApi.runBenchmark();
      setEvalData(res);
      toast('Evaluation run completed and persisted!', 'success');
    } catch (err: any) {
      console.error('Benchmark run failed:', err);
      toast(err.response?.data?.detail || 'Evaluation run failed', 'error');
    } finally {
      setEvaluating(false);
    }
  };

  const renderMetric = (val: number | undefined | null, percent = true) => {
    if (val === undefined || val === null) {
      return <span className="text-slate-500 font-mono text-xs">Not evaluated</span>;
    }
    return (
      <span className="text-white font-mono font-bold text-lg">
        {percent ? `${(val * 100).toFixed(1)}%` : val}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Cpu}
        title="AI Model, RAG & Agent Evaluation Benchmark Harness"
        subtitle="Empirical evaluation executed against labeled ground-truth dataset (backend/eval/dataset.jsonl)."
        badge={evalData?.run_id ? `Run: ${evalData.run_id}` : 'Not Evaluated'}
        actions={
          <div className="flex items-center gap-2">
            <button
              onClick={() => fetchSummary(true)}
              disabled={loading}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            {isAdmin && (
              <button
                onClick={handleRunEvaluation}
                disabled={evaluating}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-950 transition-all disabled:opacity-50"
              >
                <Play className={`w-3.5 h-3.5 ${evaluating ? 'animate-spin' : ''}`} />
                <span>{evaluating ? 'Running Evaluation...' : 'Run Benchmark Evaluation'}</span>
              </button>
            )}
          </div>
        }
      />

      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <div className="flex items-center gap-3 flex-wrap">
          <span className="w-2.5 h-2.5 rounded-full bg-cyan-400" />
          <span className="text-slate-300">
            Dataset: <span className="text-white font-semibold">{evalData?.benchmark_dataset || 'backend/eval/dataset.jsonl'}</span>
          </span>
          {evalData?.dataset_size ? (
            <span className="text-slate-400">({evalData.dataset_size} cases · hash {String(evalData.dataset_hash || '').slice(0, 10)})</span>
          ) : null}
        </div>
        <div>
          <span
            className={`px-3 py-1 rounded-full text-xs font-bold ${
              evalData?.overall_status === 'Not Evaluated'
                ? 'bg-slate-800 text-slate-400 border border-slate-700'
                : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
            }`}
          >
            {evalData?.overall_status || 'Not Evaluated'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 1</span>
            <h3 className="text-sm font-bold text-white mt-0.5">Threat Detection Performance</h3>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Precision</span>
              {renderMetric(evalData?.threat_detection?.precision)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Recall</span>
              {renderMetric(evalData?.threat_detection?.recall)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">F1 Score</span>
              {renderMetric(evalData?.threat_detection?.f1_score)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">False Positive Rate</span>
              {renderMetric(evalData?.threat_detection?.false_positive_rate)}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 2</span>
            <h3 className="text-sm font-bold text-white mt-0.5">RAG Retrieval & Freshness</h3>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Context Precision</span>
              {renderMetric(evalData?.rag_retrieval?.context_precision)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Context Recall</span>
              {renderMetric(evalData?.rag_retrieval?.context_recall)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Faithfulness</span>
              {renderMetric(evalData?.rag_retrieval?.faithfulness)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Stale Doc Leak</span>
              {renderMetric(evalData?.rag_retrieval?.stale_document_retrieval_rate)}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 3</span>
            <h3 className="text-sm font-bold text-white mt-0.5">Agent Execution & Safety</h3>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Severity Accuracy</span>
              {renderMetric(evalData?.agent_orchestration?.severity_accuracy)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">MITRE Accuracy</span>
              {renderMetric(evalData?.agent_orchestration?.mitre_accuracy)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Action Correctness</span>
              {renderMetric(evalData?.agent_orchestration?.action_correctness)}
            </div>
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Escalation Accuracy</span>
              {renderMetric(evalData?.agent_orchestration?.human_escalation_accuracy)}
            </div>
          </div>
        </div>
      </div>

      {evalData?.history && evalData.history.length > 0 && (
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-3">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Evaluation Run History</h3>
          <div className="space-y-2 text-xs font-mono">
            {evalData.history.map((h: any) => (
              <div key={h.run_id} className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <span className="text-cyan-300 font-bold">{h.run_id}</span>
                <span className="text-slate-400">commit {h.git_commit || 'unknown'} · {h.dataset_size} cases</span>
                <span className="text-emerald-400">
                  F1: {h.f1_score !== undefined ? `${(h.f1_score * 100).toFixed(1)}%` : '--'} · Sev: {h.severity_accuracy !== undefined ? `${(h.severity_accuracy * 100).toFixed(1)}%` : '--'}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
