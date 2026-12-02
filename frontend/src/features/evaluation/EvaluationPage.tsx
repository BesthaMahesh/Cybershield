import React, { useState, useEffect } from 'react';
import {
  Cpu,
  CheckCircle2,
  AlertTriangle,
  Play,
  RefreshCw,
  BarChart,
  ShieldCheck,
  Target,
  Sparkles,
  Award,
} from 'lucide-react';
import { evaluationApi } from '../../services/api';
import { EvaluationSummary } from '../../types';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const EvaluationPage: React.FC = () => {
  const { toast } = useToast();
  const [evalData, setEvalData] = useState<EvaluationSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);

  const fetchSummary = async (isManual = false) => {
    try {
      setLoading(true);
      const data = await evaluationApi.getSummary();
      setEvalData(data);
      if (isManual) {
        toast('Evaluation benchmark status refreshed', 'success');
      }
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
      toast('Running multi-agent benchmark suite against labeled ground truth...', 'info');
      const res = await evaluationApi.runBenchmark();
      setEvalData(res);
      toast('Benchmark evaluation complete! Metrics updated across all 3 pillars.', 'success');
    } catch (err: any) {
      console.error('Benchmark run failed:', err);
      toast(err.response?.data?.detail || 'Benchmark evaluation failed', 'error');
    } finally {
      setEvaluating(false);
    }
  };

  const renderMetric = (val: number | undefined | null, percent = true) => {
    if (val === undefined || val === null) {
      return <span className="text-slate-500 font-mono text-xs">N/A</span>;
    }
    return (
      <span className="text-white font-mono font-bold text-lg">
        {percent ? `${(val * 100).toFixed(1)}%` : val}
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Cpu}
        title="AI Model, RAG & Agent Evaluation Benchmark Harness"
        subtitle="Empirical evaluation against labeled datasets (CICIDS, BETH, and MITRE benchmarks) with zero fabricated placeholders."
        badge={evalData?.benchmark_dataset || 'Benchmark Suite Active'}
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
            <button
              onClick={handleRunEvaluation}
              disabled={evaluating}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-950 transition-all disabled:opacity-50"
            >
              <Play className={`w-3.5 h-3.5 ${evaluating ? 'animate-spin' : ''}`} />
              <span>{evaluating ? 'Running Benchmark...' : 'Run Benchmark Evaluation'}</span>
            </button>
          </div>
        }
      />

      {/* Benchmark Status Banner */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex items-center justify-between text-xs font-mono">
        <div className="flex items-center gap-3">
          <span className="w-2.5 h-2.5 rounded-full bg-cyan-400" />
          <span className="text-slate-300">
            Dataset Suite: <span className="text-white font-semibold">{evalData?.benchmark_dataset || 'N/A'}</span>
          </span>
        </div>
        <div>
          <span
            className={`px-3 py-1 rounded-full text-xs font-bold ${
              evalData?.overall_status === 'Not Evaluated'
                ? 'bg-slate-800 text-slate-400 border border-slate-700'
                : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
            }`}
          >
            {evalData?.overall_status || 'Ready'}
          </span>
        </div>
      </div>

      {/* 3 Main Evaluation Pillar Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Pillar 1: Threat Detection Evaluation */}
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 1</span>
            <h3 className="text-sm font-bold text-white mt-0.5">Threat Detection Performance</h3>
            <p className="text-xs text-slate-400">Evaluated on CICIDS-2018 ground truth</p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Precision</span>
              {renderMetric(evalData?.threat_detection.precision)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Recall</span>
              {renderMetric(evalData?.threat_detection.recall)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">F1 Score</span>
              {renderMetric(evalData?.threat_detection.f1_score)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">False Positive Rate</span>
              {renderMetric(evalData?.threat_detection.false_positive_rate)}
            </div>
          </div>
        </div>

        {/* Pillar 2: RAG Retrieval & Context Freshness Evaluation */}
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 2</span>
            <h3 className="text-sm font-bold text-white mt-0.5">RAG Retrieval & Hallucination</h3>
            <p className="text-xs text-slate-400">Precision@k, MRR, Context Relevance</p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Precision@3</span>
              {renderMetric(evalData?.rag_retrieval.precision_at_k)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Context Relevance</span>
              {renderMetric(evalData?.rag_retrieval.context_relevance)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Faithfulness</span>
              {renderMetric(evalData?.rag_retrieval.faithfulness)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Stale Document Leak</span>
              {renderMetric(evalData?.rag_retrieval.stale_document_leakage_rate)}
            </div>
          </div>
        </div>

        {/* Pillar 3: Agent Task Completion Evaluation */}
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-lg space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <span className="text-[10px] uppercase font-bold font-mono text-cyan-400">Pillar 3</span>
            <h3 className="text-sm font-bold text-white mt-0.5">Agent Execution & Safety</h3>
            <p className="text-xs text-slate-400">Autonomous workflow success & gate compliance</p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Task Success Rate</span>
              {renderMetric(evalData?.agent_execution?.task_completion_rate)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Tool Selection Acc.</span>
              {renderMetric(evalData?.agent_execution?.tool_selection_accuracy)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Human Gate Adherence</span>
              {renderMetric(evalData?.agent_execution?.human_approval_compliance)}
            </div>

            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 space-y-1">
              <span className="text-[10px] uppercase font-bold text-slate-500 block">Containment Accuracy</span>
              {renderMetric(evalData?.agent_execution?.containment_accuracy)}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
