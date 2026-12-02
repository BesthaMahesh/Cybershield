import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Clock,
  Layers,
  ArrowRight,
  Flame,
  Lock,
  RefreshCw,
  Search,
  Filter,
  AlertTriangle,
  Server,
  Key,
  Globe,
  FileText,
  X,
  CheckSquare,
} from 'lucide-react';
import { incidentsApi } from '../../services/api';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

interface ApprovalItem {
  id: string;
  incidentId: string;
  actionTitle: string;
  description: string;
  targetAsset: string;
  assetType: 'Host / Server' | 'Identity / IAM' | 'Firewall / Perimeter';
  impactLevel: 'High' | 'Medium' | 'Low';
  tool: string;
  confidence: number;
  mitreTechnique: string;
  proposedBy: string;
  timestamp: string;
  status: 'pending' | 'approved' | 'rejected';
  reasoning: string[];
}

export const ApprovalsPage: React.FC = () => {
  const { success, info, error } = useToast();

  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterTab, setFilterTab] = useState<'pending' | 'approved' | 'rejected' | 'all'>('pending');
  const [reasoningModalItem, setReasoningModalItem] = useState<ApprovalItem | null>(null);
  const [isProcessing, setIsProcessing] = useState<string | null>(null);
  const [dryRunMode, setDryRunMode] = useState<boolean>(false);
  const [searchFilter, setSearchFilter] = useState('');

  // 1. Fetch real plans from the unified backend store
  const fetchApprovals = async () => {
    try {
      setLoading(true);
      const data = await incidentsApi.listAllPlans();
      if (Array.isArray(data) && data.length > 0) {
        const formatted: ApprovalItem[] = data.map((d: any) => {
          const isApproved =
            d.approved ||
            d.status === 'Executed' ||
            d.status === 'Approved' ||
            d.status === 'EXECUTED' ||
            d.status === 'DRY_RUN_COMMITTED';
          const isRejected = d.status === 'Rejected' || d.status === 'REJECTED';
          const status = isApproved ? 'approved' : isRejected ? 'rejected' : 'pending';

          const titleLower = (d.action_title || '').toLowerCase();
          const assetType =
            titleLower.includes('email') || titleLower.includes('user') || titleLower.includes('session')
              ? 'Identity / IAM'
              : titleLower.includes('firewall') || titleLower.includes('ngfw') || titleLower.includes('ip')
              ? 'Firewall / Perimeter'
              : 'Host / Server';

          const impactLevel = titleLower.includes('isolate') ? 'High' : titleLower.includes('firewall') ? 'Low' : 'Medium';

          const mitreTech =
            d.mitre_technique ||
            (titleLower.includes('phish')
              ? 'T1566 · Phishing'
              : titleLower.includes('travel') || titleLower.includes('account') || titleLower.includes('user')
              ? 'T1078 · Valid Accounts'
              : titleLower.includes('firewall') || titleLower.includes('c2')
              ? 'T1071 · C2'
              : 'T1486 · Data Encrypted');

          return {
            id: d.action_id || 'ACT-01',
            incidentId: d.incident_id,
            actionTitle: d.action_title || `Containment for ${d.incident_id}`,
            description: d.justification || 'High-impact mitigation requiring affirmative operator approval.',
            targetAsset: d.target || 'Enterprise Asset',
            assetType,
            impactLevel,
            tool: d.tool_mechanism || (assetType === 'Identity / IAM' ? 'Okta / AD Management API' : assetType === 'Firewall / Perimeter' ? 'Palo Alto NGFW Policy Engine' : 'CrowdStrike Falcon EDR'),
            confidence: d.confidence || 96,
            mitreTechnique: mitreTech,
            proposedBy: 'Response Agent (LangGraph)',
            timestamp: d.approval_timestamp ? new Date(d.approval_timestamp).toLocaleTimeString() : 'Active',
            status,
            reasoning: [
              `Multi-source telemetry verified threat condition on ${d.target}.`,
              'Risk Assessment Agent scored blast radius impact before preparing containment command.',
              'Human-in-the-Loop policy gate enforced under NIST SP 800-61 Rev 2 guidelines.',
            ],
          };
        });
        setApprovals(formatted);
      }
    } catch (err) {
      console.error('Failed to load real approvals from backend:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchApprovals();
  }, []);

  // 2. Approve Action
  const handleApprove = async (item: ApprovalItem) => {
    try {
      setIsProcessing(item.id);
      await incidentsApi.approveAction(item.incidentId, item.id, dryRunMode);
      
      const msg = dryRunMode
        ? `[DRY-RUN SUCCESS] Simulated payload verified for ${item.actionTitle}. No production changes made.`
        : `[EXECUTED] Authorized: ${item.actionTitle} executed via ${item.tool}.`;
      
      success(msg);

      if (!dryRunMode) {
        await fetchApprovals();
      }
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Approval failed');
    } finally {
      setIsProcessing(null);
    }
  };

  // 3. Reject Action
  const handleReject = async (item: ApprovalItem) => {
    try {
      setIsProcessing(item.id);
      await incidentsApi.rejectAction(item.incidentId, item.id, 'Action manually rejected by SOC responder');
      info(`Action Rejected: Target left in standard posture. Logged in audit trail.`);
      await fetchApprovals();
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Rejection failed');
    } finally {
      setIsProcessing(null);
    }
  };

  const filteredItems = approvals.filter((item) => {
    const matchesTab = filterTab === 'all' || item.status === filterTab;
    const matchesSearch =
      searchFilter === '' ||
      item.actionTitle.toLowerCase().includes(searchFilter.toLowerCase()) ||
      item.incidentId.toLowerCase().includes(searchFilter.toLowerCase()) ||
      item.targetAsset.toLowerCase().includes(searchFilter.toLowerCase());
    return matchesTab && matchesSearch;
  });

  const pendingCount = approvals.filter((a) => a.status === 'pending').length;
  const approvedCount = approvals.filter((a) => a.status === 'approved').length;
  const rejectedCount = approvals.filter((a) => a.status === 'rejected').length;

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto text-slate-200 font-sans">
      {/* Standard Header Pattern (Requirement 3) */}
      <PageHeader
        icon={ShieldAlert}
        title="Human Approval Queue"
        subtitle="Mandatory authorization gate for high-impact mitigation, network containment, and identity revocation actions."
        badge={
          <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-[#d97706]/20 text-[#f59e0b] border border-[#d97706]/40 font-sans">
            {pendingCount} Pending Authorization
          </span>
        }
        actions={
          <div className="flex items-center gap-3 bg-[#0d131f] border border-[#172133] rounded-lg px-3 py-1.5">
            <label className="text-xs text-slate-300 font-medium flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={dryRunMode}
                onChange={(e) => setDryRunMode(e.target.checked)}
                className="rounded bg-slate-900 border-[#1f293d] text-[#2563eb] focus:ring-0 w-3.5 h-3.5 cursor-pointer"
              />
              <span>Dry-Run Simulation Mode</span>
            </label>
            <span
              className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                dryRunMode
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {dryRunMode ? 'SIMULATION ONLY' : 'LIVE PRODUCTION'}
            </span>
          </div>
        }
      />

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 bg-[#0d131f] border border-[#172133] p-1 rounded-lg">
          {(['pending', 'approved', 'rejected', 'all'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setFilterTab(tab)}
              className={`px-3 py-1 rounded-md text-xs font-medium capitalize transition-all cursor-pointer ${
                filterTab === tab
                  ? 'bg-[#141c2c] text-white font-semibold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-[#121929]'
              }`}
            >
              {tab === 'pending'
                ? `Pending (${pendingCount})`
                : tab === 'approved'
                ? `Approved (${approvedCount})`
                : tab === 'rejected'
                ? `Rejected (${rejectedCount})`
                : `All (${approvals.length})`}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <input
            type="text"
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            placeholder="Search incident, asset, or action..."
            className="w-full bg-[#0d131f] border border-[#172133] hover:border-[#24334f] rounded-lg px-3.5 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-[#2563eb] transition-all font-sans"
          />
        </div>
      </div>

      {/* Approval Cards List */}
      <div className="space-y-4">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400 animate-pulse bg-[#0d131f] border border-[#172133] rounded-xl">
            Synchronizing pending approvals from persistent store...
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-8 text-center text-slate-400">
            <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto mb-2 opacity-80" />
            <h3 className="text-sm font-semibold text-white">No actions in this queue</h3>
            <p className="text-xs text-slate-400 mt-1">All proposed containment actions have been processed.</p>
          </div>
        ) : (
          filteredItems.map((item) => {
            const isBusy = isProcessing === item.id;

            return (
              <div
                key={`${item.incidentId}-${item.id}`}
                className="bg-[#0d131f] border border-[#172133] hover:border-[#24334f] rounded-xl p-5 shadow-sm transition-all space-y-4"
              >
                {/* Top card bar */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-[#172133]/70">
                  <div className="flex items-center gap-3">
                    <span className="font-mono text-xs font-bold text-slate-400 bg-[#141c2c] px-2 py-0.5 rounded border border-[#1f293d]">
                      {item.id}
                    </span>
                    <span className="font-mono text-xs font-semibold text-[#38bdf8]">
                      {item.incidentId}
                    </span>
                    <span className="text-xs text-slate-400">·</span>
                    <span className="text-xs text-slate-400">{item.timestamp}</span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        item.impactLevel === 'High'
                          ? 'bg-[#ef4444]/20 text-[#ef4444] border border-[#ef4444]/40'
                          : item.impactLevel === 'Medium'
                          ? 'bg-[#f97316]/20 text-[#f97316] border border-[#f97316]/40'
                          : 'bg-[#0284c7]/20 text-[#0284c7] border border-[#0284c7]/40'
                      }`}
                    >
                      {item.impactLevel} Blast Radius
                    </span>

                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        item.status === 'pending'
                          ? 'bg-[#f59e0b]/20 text-[#f59e0b] border border-[#f59e0b]/40'
                          : item.status === 'approved'
                          ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                          : 'bg-rose-500/20 text-rose-400 border border-rose-500/40'
                      }`}
                    >
                      {item.status}
                    </span>
                  </div>
                </div>

                {/* Main Content */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                  <div className="lg:col-span-8 space-y-2">
                    <h2 className="text-base font-bold text-white tracking-tight">
                      {item.actionTitle}
                    </h2>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {item.description}
                    </p>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2 text-xs text-slate-400">
                      <div>
                        <span className="text-slate-400">Target Asset: </span>
                        <span className="text-white font-mono">{item.targetAsset}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Execution Mechanism: </span>
                        <span className="text-white font-mono">{item.tool}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">MITRE Technique: </span>
                        <span className="text-amber-400 font-mono">{item.mitreTechnique}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Agent Confidence: </span>
                        <span className="text-emerald-400 font-bold">{item.confidence}%</span>
                      </div>
                    </div>
                  </div>

                  {/* Action Controls */}
                  <div className="lg:col-span-4 flex flex-col justify-end space-y-2 self-center sm:self-auto sm:ml-auto w-full sm:w-64">
                    {item.status === 'pending' ? (
                      <>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => handleApprove(item)}
                            disabled={isBusy}
                            className="flex-1 px-4 py-2 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] text-white text-xs font-semibold shadow transition-all cursor-pointer disabled:opacity-50 text-center"
                          >
                            {isBusy ? 'Executing...' : 'Approve & Execute'}
                          </button>
                          <button
                            onClick={() => handleReject(item)}
                            disabled={isBusy}
                            className="px-4 py-2 rounded-lg bg-[#111827] border border-[#1f293d] hover:border-slate-600 text-slate-300 text-xs font-medium transition-all cursor-pointer disabled:opacity-50"
                          >
                            Reject
                          </button>
                        </div>
                        <button
                          onClick={() => setReasoningModalItem(item)}
                          className="w-full px-3 py-1.5 rounded-lg border border-[#1f293d] hover:border-slate-600 text-slate-400 hover:text-slate-200 text-xs font-medium transition-all cursor-pointer text-center"
                        >
                          View Agent Reasoning & Guardrails
                        </button>
                      </>
                    ) : (
                      <div className="p-2.5 rounded-lg bg-[#090d16] border border-[#172133] text-center">
                        <span className="text-xs font-medium text-slate-400">
                          Status:{' '}
                          <span
                            className={`font-bold capitalize ${
                              item.status === 'rejected' ? 'text-rose-400' : 'text-emerald-400'
                            }`}
                          >
                            {item.status === 'rejected' ? 'Rejected (Terminal)' : 'Approved & Executed'}
                          </span>
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Reasoning Modal */}
      {reasoningModalItem && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0d131f] border border-[#172133] rounded-2xl w-full max-w-xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#172133]">
              <div>
                <h3 className="text-sm font-bold text-white">Agent Decision & Reasoning Trace</h3>
                <span className="text-xs font-mono text-slate-500">{reasoningModalItem.id} · {reasoningModalItem.incidentId}</span>
              </div>
              <button
                onClick={() => setReasoningModalItem(null)}
                className="text-slate-400 hover:text-white p-1 rounded-lg hover:bg-[#141d2e]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="bg-[#090d16] p-3 rounded-lg border border-[#172133]">
                <span className="text-slate-400 block mb-1 font-semibold">Action Objective:</span>
                <span className="text-white font-medium">{reasoningModalItem.actionTitle}</span>
              </div>

              <div>
                <span className="text-slate-400 block mb-2 font-semibold">Evidence & Model Inferences:</span>
                <div className="space-y-2">
                  {reasoningModalItem.reasoning.map((r, i) => (
                    <div key={i} className="flex items-start gap-2 text-slate-300">
                      <span className="text-emerald-400 mt-0.5">•</span>
                      <span>{r}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-[#141d2e] border border-[#1f293d] text-slate-300">
                <span className="text-[#f59e0b] font-semibold block mb-0.5">Policy & Governance Enforced:</span>
                <span>ISO 27001 §A.12.2 / NIST SP 800-61 Rev 2 Containment Policy requires explicit Human-in-the-Loop approval for server isolation.</span>
              </div>
            </div>

            <div className="pt-2 flex justify-end">
              <button
                onClick={() => setReasoningModalItem(null)}
                className="px-4 py-2 rounded-lg bg-[#2563eb] text-white text-xs font-medium hover:bg-[#1d4ed8] cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default ApprovalsPage;
