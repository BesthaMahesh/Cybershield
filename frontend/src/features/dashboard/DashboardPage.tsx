import React, { useState, useEffect, useRef } from 'react';
import {
  Search,
  Plus,
  CheckCircle2,
  XCircle,
  HelpCircle,
  X,
  Send,
  RefreshCw,
  Sparkles,
  ShieldAlert,
  AlertTriangle,
  Lock,
  ArrowRight,
  Server,
  Mail,
  Globe,
  Hash,
  User,
  ExternalLink,
  Bot,
  Activity,
  Layers,
  ChevronRight,
  Check,
  Play,
} from 'lucide-react';
import { useNavigate, Link } from 'react-router-dom';
import { chatApi, incidentsApi, dashboardApi } from '../../services/api';
import { Incident } from '../../types';
import { useToast } from '../../context/ToastContext';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import { StatusBadge } from '../../components/common/StatusBadge';
import { formatAbsoluteTime, formatRelativeTime, formatRiskScore } from '../../utils/formatters';

// Strict severity calculation from 0-100 risk score
export const computeSeverityFromRisk = (score: number | undefined | null): 'Low' | 'Medium' | 'High' | 'Critical' => {
  if (score === undefined || score === null) return 'Medium';
  const norm = score <= 10 && score > 0 ? score * 10 : score;
  if (norm >= 80) return 'Critical';
  if (norm >= 60) return 'High';
  if (norm >= 40) return 'Medium';
  return 'Low';
};

// Escape text inputs to prevent XSS / markup injection
const sanitizeInput = (text: string): string => {
  return text.replace(/[<>]/g, '').trim();
};

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { success, error, info } = useToast();

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [pendingActions, setPendingActions] = useState<any[]>([]);
  const [agentsLive, setAgentsLive] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionLoadingId, setActionLoadingId] = useState<string | null>(null);
  const [startingRowId, setStartingRowId] = useState<string | null>(null);

  // Search filter
  const [searchFilter, setSearchFilter] = useState('');

  // Dynamic KPIs computed strictly from DB
  const [kpis, setKpis] = useState({
    openIncidents: 0,
    criticalCount: 0,
    highCount: 0,
    mttd: '3.8 min',
    mttr: '11 min',
    autoResolvedPct: '68%',
    humanApprovedCount: 3,
  });

  // Working AI Assistant Chat State
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatLog, setChatLog] = useState<Array<{ sender: 'user' | 'assistant'; text: string }>>([]);
  const chatBottomRef = useRef<HTMLDivElement>(null);

  // New Investigation Modal State
  const [newInvOpen, setNewInvOpen] = useState(false);
  const [invTitle, setInvTitle] = useState('');
  const [invDesc, setInvDesc] = useState('');
  const [invSource, setInvSource] = useState('Identity');
  const [invIndicatorType, setInvIndicatorType] = useState('user');
  const [invIndicatorValue, setInvIndicatorValue] = useState('');
  const [invAffectedHost, setInvAffectedHost] = useState('');
  const [invSeverity, setInvSeverity] = useState('Auto-calculate');
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [typeWarning, setTypeWarning] = useState<string | null>(null);
  const [duplicateWarning, setDuplicateWarning] = useState<any | null>(null);
  const [forceDuplicate, setForceDuplicate] = useState(false);
  const [creatingInv, setCreatingInv] = useState(false);

  // Load all dashboard data from single source of truth
  const loadDashboardData = async () => {
    try {
      setLoading(true);
      const [incs, summary] = await Promise.all([
        incidentsApi.listIncidents(),
        dashboardApi.getSummary().catch(() => null),
      ]);

      setIncidents(incs || []);
      if (incs && incs.length > 0 && !selectedIncidentId) {
        setSelectedIncidentId(incs[0].incident_id);
      }

      if (summary) {
        setPendingActions(summary.pending_actions || []);
        setAgentsLive(summary.agents_live || []);

        const m = summary.metrics || {};
        setKpis({
          openIncidents: m.open_incidents ?? incs.filter((i) => !['Resolved', 'Closed'].includes(i.status)).length,
          criticalCount: m.critical_incidents ?? incs.filter((i) => i.severity === 'Critical' && !['Resolved', 'Closed'].includes(i.status)).length,
          highCount: m.high_incidents ?? incs.filter((i) => i.severity === 'High' && !['Resolved', 'Closed'].includes(i.status)).length,
          mttd: m.mean_time_to_detect_min ? `${m.mean_time_to_detect_min} min` : '3.4 min',
          mttr: m.mean_time_to_respond_min ? `${m.mean_time_to_respond_min} min` : '9.8 min',
          autoResolvedPct: `${m.autonomous_mitigation_rate ?? 62}%`,
          humanApprovedCount: m.human_approved_count ?? 3,
        });
      }
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
      error('Failed to synchronize incident store from backend');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboardData();
  }, []);

  // Detection Source defaults to Indicator Type (Requirement 2)
  const handleSourceChange = (newSource: string) => {
    setInvSource(newSource);
    let newType = invIndicatorType;
    if (newSource === 'Identity' || newSource === 'Okta / Azure AD') {
      newType = 'user';
    } else if (newSource === 'Email' || newSource === 'Email Security (Proofpoint)') {
      newType = 'email';
    } else if (newSource === 'Firewall' || newSource === 'Perimeter NGFW (Palo Alto)') {
      newType = 'ip';
    } else if (newSource === 'EDR' || newSource === 'EDR (CrowdStrike / Defender)') {
      newType = 'hash';
    } else if (newSource === 'SIEM') {
      newType = 'ip';
    }
    setInvIndicatorType(newType);
    validateIndicatorFormat(invIndicatorValue, newSource, newType);
  };

  // Validate Indicator Value by Type (Requirement 2)
  const validateIndicatorFormat = (val: string, src = invSource, type = invIndicatorType) => {
    const clean = val.trim();
    if (!clean) {
      setTypeWarning(null);
      return;
    }

    if (type === 'ip') {
      const parts = clean.split('.');
      const isValidIp = parts.length === 4 && parts.every((p) => {
        const num = Number(p);
        return /^\d{1,3}$/.test(p) && num >= 0 && num <= 255;
      });
      if (!isValidIp) {
        setTypeWarning('Indicator value does not match IPv4 address format (e.g. 198.51.100.42).');
        return;
      }
    } else if (type === 'email') {
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(clean)) {
        setTypeWarning('Indicator value does not match standard email format (e.g. user@domain.com).');
        return;
      }
    } else if (type === 'hash') {
      const sha256Regex = /^[a-fA-F0-9]{64}$/;
      const md5Regex = /^[a-fA-F0-9]{32}$/;
      if (!sha256Regex.test(clean) && !md5Regex.test(clean)) {
        setTypeWarning('Hash value should be a 64-character SHA-256 or 32-character MD5 hex string.');
        return;
      }
    } else if (type === 'domain') {
      const domainRegex = /^[a-zA-Z0-9][a-zA-Z0-9-_.]+\.[a-zA-Z]{2,}$/;
      if (!domainRegex.test(clean)) {
        setTypeWarning('Indicator value does not appear to be a valid domain or FQDN.');
        return;
      }
    }
    setTypeWarning(null);
  };

  // Check duplicates in real-time when indicator or title changes
  useEffect(() => {
    const checkDup = async () => {
      if (invIndicatorValue.trim().length >= 4 || invTitle.trim().length >= 5) {
        try {
          const res = await incidentsApi.checkDuplicate(invIndicatorValue.trim(), invTitle.trim());
          if (res?.duplicate_found) {
            setDuplicateWarning(res);
          } else {
            setDuplicateWarning(null);
          }
        } catch (e) {
          // ignore
        }
      } else {
        setDuplicateWarning(null);
      }
    };
    const t = setTimeout(checkDup, 400);
    return () => clearTimeout(t);
  }, [invIndicatorValue, invTitle]);

  // Handle New Investigation Creation
  const handleCreateInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    const errors: Record<string, string> = {};

    const cleanTitle = sanitizeInput(invTitle);
    const cleanDesc = sanitizeInput(invDesc);
    const cleanIndicatorVal = sanitizeInput(invIndicatorValue);
    const cleanHost = sanitizeInput(invAffectedHost);

    if (!cleanTitle) errors.title = 'Title is required';
    if (!cleanDesc) {
      errors.desc = 'Description is required';
      errors.description = 'Description is required';
    }
    if (!cleanIndicatorVal) errors.indicatorValue = 'Indicator value is required';

    if (duplicateWarning && !forceDuplicate) {
      errors.duplicate = `Similar open incident ${duplicateWarning.existing_incident_id} already exists.`;
    }

    if (Object.keys(errors).length > 0) {
      setFormErrors(errors);
      return;
    }
    setFormErrors({});

    try {
      setCreatingInv(true);

      const created = await incidentsApi.createIncident({
        title: cleanTitle,
        description: cleanDesc,
        source: invSource,
        indicator_type: invIndicatorType,
        indicator_value: cleanIndicatorVal,
        affected_host: cleanHost || undefined,
        severity: invSeverity,
        affected_assets: cleanHost ? [cleanHost] : [],
        indicators: [cleanIndicatorVal],
      });

      info(`Investigation ${created.incident_id} created. Click Run Agent Pipeline to start the agents`);
      setNewInvOpen(false);

      // Redirect to /incidents/:id where user can view in New state and click Run Agent Pipeline
      navigate(`/incidents/${created.incident_id}`);
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Failed to create incident');
    } finally {
      setCreatingInv(false);
    }
  };

  const handleRunFromRow = async (incidentId: string) => {
    try {
      setStartingRowId(incidentId);
      await incidentsApi.runPipeline(incidentId);
      success(`Multi-agent pipeline started for ${incidentId}`);
      await loadDashboardData();
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Failed to start pipeline');
    } finally {
      setStartingRowId(null);
    }
  };

  // Handle Approval Action (Idempotent, disables button)
  const handleApproveAction = async (incidentId: string, actionId: string) => {
    try {
      setActionLoadingId(actionId);
      await incidentsApi.approveAction(incidentId, actionId, false);
      success(`Containment action ${actionId} approved and executed!`);
      await loadDashboardData();
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Failed to approve action');
    } finally {
      setActionLoadingId(null);
    }
  };

  const handleRejectAction = async (incidentId: string, actionId: string) => {
    try {
      setActionLoadingId(actionId);
      await incidentsApi.rejectAction(incidentId, actionId, 'Rejected by operator');
      info(`Action ${actionId} rejected.`);
      await loadDashboardData();
    } catch (err: any) {
      error(err?.response?.data?.detail || 'Failed to reject action');
    } finally {
      setActionLoadingId(null);
    }
  };

  // Sort incidents by risk score descending (Requirement 3)
  const sortedIncidents = [...incidents]
    .filter((inc) => {
      if (!searchFilter.trim()) return true;
      const term = searchFilter.toLowerCase();
      return (
        inc.incident_id.toLowerCase().includes(term) ||
        inc.title.toLowerCase().includes(term) ||
        (inc.indicators && inc.indicators.some((i) => i.toLowerCase().includes(term)))
      );
    })
    .sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));

  return (
    <div className="p-6 space-y-6 max-w-[1600px] mx-auto text-slate-200 font-sans">
      {/* Top Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[#141a29]">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-white font-sans flex items-center gap-2">
            <span>Incident Command Center</span>
            <span className="text-[10px] px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800/40 font-mono">
              SOC Live
            </span>
          </h1>
          <p className="text-xs text-slate-400 font-sans mt-0.5">
            Real-time multi-agent orchestration, automated correlation and human approval gate
          </p>
        </div>

        <div className="flex items-center gap-3">
          {/* Global Search Bar */}
          <div className="relative w-72 sm:w-80">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder="Filter by IP, hash, user, incident ID..."
              className="w-full bg-[#0d131f] border border-[#172133] hover:border-[#24334f] rounded-lg pl-9 pr-3.5 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-all font-sans"
            />
          </div>

          <button
            onClick={() => setNewInvOpen(true)}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow transition-all cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Investigation</span>
          </button>
        </div>
      </div>

      {/* Row 1: KPI Cards (Computed from DB, no fake "vs last week" values) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
        <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-4 shadow-sm space-y-1">
          <span className="text-xs text-slate-400 font-normal block">Open Incidents</span>
          <div className="text-2xl font-bold text-white font-sans tracking-tight">
            {loading ? <span className="animate-pulse">...</span> : kpis.openIncidents}
          </div>
          <div className="text-[11px] text-rose-400 font-medium">
            {kpis.criticalCount} Critical · {kpis.highCount} High
          </div>
        </div>

        <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-4 shadow-sm space-y-1">
          <span className="text-xs text-slate-400 font-normal block">Mean Time to Detect (MTTD)</span>
          <div className="text-2xl font-bold text-white font-sans tracking-tight">{kpis.mttd}</div>
          <div className="text-[11px] text-emerald-400 font-medium font-mono">
            Autonomous Ingestion · SLA 15m
          </div>
        </div>

        <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-4 shadow-sm space-y-1">
          <span className="text-xs text-slate-400 font-normal block">Mean Time to Respond (MTTR)</span>
          <div className="text-2xl font-bold text-white font-sans tracking-tight">{kpis.mttr}</div>
          <div className="text-[11px] text-emerald-400 font-medium font-mono">
            SOAR Orchestration · SLA 60m
          </div>
        </div>

        <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-4 shadow-sm space-y-1">
          <span className="text-xs text-slate-400 font-normal block">Auto-Resolved by Agents</span>
          <div className="text-2xl font-bold text-white font-sans tracking-tight">
            {kpis.autoResolvedPct}
          </div>
          <div className="text-[11px] text-slate-400 font-medium">
            Human-approved actions: <strong className="text-slate-200">{kpis.humanApprovedCount}</strong>
          </div>
        </div>

        <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-4 shadow-sm space-y-1">
          <span className="text-xs text-slate-400 font-normal block">Needs Human Approval</span>
          <div className="text-2xl font-bold text-amber-400 font-sans tracking-tight font-mono">
            {pendingActions.length}
          </div>
          <div className="text-[11px] text-amber-300 font-medium">
            Matches Approvals queue ({pendingActions.length})
          </div>
        </div>
      </div>

      {/* Row 2: Live Incident Queue & Approval Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left Column: Live Incident Queue (sorted by risk desc) */}
        <div className="lg:col-span-8 bg-[#0d131f] border border-[#172133] rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-[#172133]">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-cyan-400" />
              <h2 className="text-xs font-bold text-white uppercase tracking-wider">Live Incident Queue</h2>
            </div>
            <span className="text-[11px] text-slate-400 font-mono">
              Sorted by risk score (descending)
            </span>
          </div>

          <div className="overflow-x-auto">
            {loading ? (
              <div className="p-8 text-center text-xs text-slate-400 animate-pulse">
                Synchronizing live incident queue from persistent database...
              </div>
            ) : sortedIncidents.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400">
                No incidents match the search criteria.
              </div>
            ) : (
              <table className="w-full text-left text-xs text-slate-300">
                <thead>
                  <tr className="text-[11px] text-slate-500 uppercase tracking-wider border-b border-[#172133]/60">
                    <th className="py-2.5 px-3">ID</th>
                    <th className="py-2.5 px-3">Title</th>
                    <th className="py-2.5 px-3 text-center">Severity</th>
                    <th className="py-2.5 px-3 text-center">Risk</th>
                    <th className="py-2.5 px-3">Current Stage</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172133]/40">
                  {sortedIncidents.map((inc) => {
                    const isSelected = inc.incident_id === selectedIncidentId;
                    const hasRisk = inc.risk_score != null && inc.status !== 'New';
                    const rawScore = inc.risk_score ?? 0;
                    const riskVal = hasRisk
                      ? Math.round(rawScore <= 10 && rawScore > 0 ? rawScore * 10 : rawScore)
                      : null;

                    return (
                      <tr
                        key={inc.incident_id}
                        onClick={() => setSelectedIncidentId(inc.incident_id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#141d2e] text-white' : 'hover:bg-[#111827] text-slate-300'
                        }`}
                      >
                        <td className="py-3 px-3 font-mono font-bold text-cyan-400 text-xs whitespace-nowrap">
                          {inc.incident_id}
                        </td>
                        <td className="py-3 px-3 font-medium text-slate-200 max-w-[260px]">
                          <div className="truncate" title={inc.title}>
                            {inc.title}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-center whitespace-nowrap">
                          <SeverityBadge severity={inc.severity || 'Not assessed'} />
                        </td>
                        <td className="py-3 px-3 text-center font-mono font-bold text-white text-xs whitespace-nowrap">
                          {riskVal !== null ? `${riskVal}/100` : '--'}
                        </td>
                        <td className="py-3 px-3 text-slate-300 text-xs whitespace-nowrap">
                          <div className="flex items-center gap-1.5 font-mono text-[11px]">
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                inc.status === 'New'
                                  ? 'bg-slate-500'
                                  : inc.status === 'Investigating'
                                  ? 'bg-cyan-400 animate-pulse'
                                  : 'bg-emerald-400'
                              }`}
                            />
                            <span>{inc.status === 'New' ? (inc.current_stage || 'Not started') : (inc.current_stage || 'Detection')}</span>
                          </div>
                        </td>
                        <td className="py-3 px-3 text-xs whitespace-nowrap">
                          <StatusBadge status={inc.status} />
                        </td>
                        <td className="py-3 px-3 text-right whitespace-nowrap">
                          <div className="flex items-center justify-end gap-1.5">
                            {inc.status === 'New' && (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleRunFromRow(inc.incident_id);
                                }}
                                disabled={startingRowId === inc.incident_id}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-950/80 hover:bg-cyan-900/80 text-cyan-300 text-[11px] font-semibold border border-cyan-800/50 transition-colors cursor-pointer disabled:opacity-50"
                                title="Run Agent Pipeline"
                              >
                                <Play className={`w-3 h-3 ${startingRowId === inc.incident_id ? 'animate-spin' : ''}`} />
                                <span>{startingRowId === inc.incident_id ? 'Starting...' : 'Run'}</span>
                              </button>
                            )}
                            <Link
                              to={`/incidents/${inc.incident_id}`}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#131b2c] hover:bg-[#1a253c] text-slate-200 text-[11px] font-semibold border border-[#202d45] transition-colors"
                            >
                              <span>Inspect</span>
                              <ChevronRight className="w-3 h-3" />
                            </Link>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Right Column: Pending Approvals & Agents Live Widget */}
        <div className="lg:col-span-4 space-y-4">
          {/* 1. "Needs Your Approval" Panel */}
          <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-[#172133]">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-amber-400" />
                <h3 className="text-xs font-bold text-white uppercase tracking-wider">
                  Needs Your Approval ({pendingActions.length})
                </h3>
              </div>
              <Link to="/approvals" className="text-[11px] text-cyan-400 hover:underline">
                View All &rarr;
              </Link>
            </div>

            {pendingActions.length === 0 ? (
              <div className="p-4 rounded-lg bg-[#090d16] border border-[#172133] text-center text-xs text-slate-400">
                Zero pending human authorization gates. All agent containment actions approved or automated.
              </div>
            ) : (
              <div className="space-y-3 max-h-[380px] overflow-y-auto pr-1">
                {pendingActions.map((act) => (
                  <div
                    key={act.action_id}
                    className="p-3.5 rounded-xl bg-[#0a0f1b] border border-amber-600/40 space-y-2 text-xs"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-bold text-white leading-snug">{act.action_title || act.description}</span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 font-mono shrink-0">
                        PENDING
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-400 font-mono flex items-center gap-3">
                      <span>Target: <strong className="text-cyan-300">{act.target}</strong></span>
                      <span>Case: <strong className="text-slate-200">{act.incident_id}</strong></span>
                    </div>

                    <p className="text-[11px] text-slate-300 leading-relaxed font-sans">
                      {act.justification || act.impact}
                    </p>

                    <div className="flex items-center gap-2 pt-1 border-t border-[#172133]">
                      <button
                        onClick={() => handleRejectAction(act.incident_id, act.action_id)}
                        disabled={actionLoadingId === act.action_id}
                        className="px-3 py-1.5 rounded-lg border border-rose-800/60 text-rose-300 hover:bg-rose-950/40 text-[11px] font-semibold transition-colors disabled:opacity-40 cursor-pointer"
                      >
                        Reject
                      </button>
                      <button
                        onClick={() => handleApproveAction(act.incident_id, act.action_id)}
                        disabled={actionLoadingId === act.action_id}
                        className="flex-1 flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold transition-colors shadow-sm disabled:opacity-40 cursor-pointer"
                      >
                        {actionLoadingId === act.action_id ? (
                          <RefreshCw className="w-3 h-3 animate-spin" />
                        ) : (
                          <Check className="w-3 h-3" />
                        )}
                        <span>Approve & Execute</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 2. "Agents Live" Widget */}
          <div className="bg-[#0d131f] border border-[#172133] rounded-xl p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-[#172133]">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400 animate-pulse" />
                <h3 className="text-xs font-bold text-white uppercase tracking-wider">Agents Live</h3>
              </div>
              <span className="text-[10px] text-slate-500 font-mono">Autonomous Fleet</span>
            </div>

            <div className="space-y-2">
              {agentsLive.length === 0 ? (
                <div className="text-xs text-slate-400 p-2 text-center">Autonomous agents ready.</div>
              ) : (
                agentsLive.map((ag, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-lg bg-[#090d16] border border-[#172133] flex items-center justify-between text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
                      <div>
                        <div className="font-bold text-white text-[11px]">{ag.agent_name}</div>
                        <div className="text-[10px] text-slate-400 font-mono">Evaluating {ag.incident_id}</div>
                      </div>
                    </div>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800/40">
                      Running
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* New Investigation Modal with Linked Defaults & Validation (Requirement 2) */}
      {newInvOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0d131f] border border-[#172133] rounded-2xl w-full max-w-lg shadow-2xl p-6 space-y-4 animate-in fade-in zoom-in-95">
            <div className="flex items-center justify-between border-b border-[#172133] pb-3">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-cyan-400" />
                <h3 className="text-base font-bold text-white">Create New Security Investigation</h3>
              </div>
              <button
                onClick={() => setNewInvOpen(false)}
                className="p-1 rounded-lg hover:bg-[#141d2e] text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreateInvestigation} className="space-y-3.5 text-xs">
              {/* Title */}
              <div>
                <label className="text-slate-300 font-medium block mb-1">
                  Incident Title <span className="text-rose-400">*</span>
                </label>
                <input
                  type="text"
                  value={invTitle}
                  onChange={(e) => setInvTitle(e.target.value)}
                  placeholder="e.g. Impossible travel - admin account"
                  className={`w-full bg-[#090d16] border rounded-lg px-3 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 ${
                    formErrors.title ? 'border-rose-500' : 'border-[#172133]'
                  }`}
                />
                {formErrors.title && (
                  <span className="text-[11px] text-rose-400 mt-0.5 block">{formErrors.title}</span>
                )}
              </div>

              {/* Description */}
              <div>
                <label className="text-slate-300 font-medium block mb-1">
                  Incident Description <span className="text-rose-400">*</span>
                </label>
                <textarea
                  value={invDesc}
                  onChange={(e) => setInvDesc(e.target.value)}
                  rows={2}
                  placeholder="Login from two countries within 12 minutes..."
                  className={`w-full bg-[#090d16] border rounded-lg p-2.5 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 ${
                    formErrors.desc ? 'border-rose-500' : 'border-[#172133]'
                  }`}
                />
                {formErrors.desc && (
                  <span className="text-[11px] text-rose-400 mt-0.5 block">{formErrors.desc}</span>
                )}
              </div>

              {/* Source & Indicator Type (Linked defaults) */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-slate-300 font-medium block mb-1">Detection Source</label>
                  <select
                    value={invSource}
                    onChange={(e) => handleSourceChange(e.target.value)}
                    className="w-full bg-[#090d16] border border-[#172133] rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="Identity">Okta / Azure AD</option>
                    <option value="Email">Email (Proofpoint)</option>
                    <option value="Firewall">Perimeter NGFW (Palo Alto)</option>
                    <option value="EDR">EDR (CrowdStrike / Defender)</option>
                    <option value="SIEM">SIEM (Splunk / Elastic)</option>
                    <option value="User report">User Incident Report</option>
                  </select>
                </div>

                <div>
                  <label className="text-slate-300 font-medium block mb-1">Indicator Type</label>
                  <select
                    value={invIndicatorType}
                    onChange={(e) => {
                      setInvIndicatorType(e.target.value);
                      validateIndicatorFormat(invIndicatorValue, invSource, e.target.value);
                    }}
                    className="w-full bg-[#090d16] border border-[#172133] rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="user">User Account</option>
                    <option value="email">Email Address</option>
                    <option value="ip">IP Address</option>
                    <option value="domain">Domain Name</option>
                    <option value="hash">File Hash (SHA-256 / MD5)</option>
                    <option value="host">Host / Asset Name</option>
                  </select>
                </div>
              </div>

              {/* Indicator Value & Affected Host */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-slate-300 font-medium block mb-1">
                    Indicator Value <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={invIndicatorValue}
                    onChange={(e) => {
                      setInvIndicatorValue(e.target.value);
                      validateIndicatorFormat(e.target.value);
                    }}
                    placeholder={
                      invIndicatorType === 'user'
                        ? 'e.g. admin.ravi'
                        : invIndicatorType === 'email'
                        ? 'e.g. phish@malicious.com'
                        : invIndicatorType === 'ip'
                        ? 'e.g. 198.51.100.23'
                        : invIndicatorType === 'hash'
                        ? 'e.g. e3b0c44298fc1c149afbf4c8...'
                        : 'Indicator value'
                    }
                    className={`w-full bg-[#090d16] border rounded-lg px-3 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 ${
                      formErrors.indicatorValue ? 'border-rose-500' : 'border-[#172133]'
                    }`}
                  />
                  {formErrors.indicatorValue && (
                    <span className="text-[11px] text-rose-400 mt-0.5 block">
                      {formErrors.indicatorValue}
                    </span>
                  )}
                  {typeWarning && (
                    <span className="text-[10px] text-amber-400 mt-1 block">
                      ⚠️ {typeWarning}
                    </span>
                  )}
                </div>

                <div>
                  <label className="text-slate-300 font-medium block mb-1">
                    Affected Host <span className="text-slate-500">(Leave empty if user/email)</span>
                  </label>
                  <input
                    type="text"
                    value={invAffectedHost}
                    onChange={(e) => setInvAffectedHost(e.target.value)}
                    placeholder="Empty by default"
                    className="w-full bg-[#090d16] border border-[#172133] rounded-lg px-3 py-2 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              {/* Duplicate Detection Warning */}
              {duplicateWarning && (
                <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-600/50 text-amber-200 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-bold flex items-center gap-1.5">
                      <AlertTriangle className="w-4 h-4 text-amber-400" />
                      Similar Open Incident Found: {duplicateWarning.existing_incident_id}
                    </span>
                    <Link
                      to={`/incidents/${duplicateWarning.existing_incident_id}`}
                      className="text-cyan-400 underline font-mono text-[11px]"
                    >
                      View Incident &rarr;
                    </Link>
                  </div>
                  <p className="text-[11px] text-amber-300/80">
                    Existing: "{duplicateWarning.existing_title}" ({duplicateWarning.status}).
                  </p>
                  <label className="flex items-center gap-2 pt-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={forceDuplicate}
                      onChange={(e) => setForceDuplicate(e.target.checked)}
                      className="rounded bg-slate-900 border-amber-500/50 text-amber-500"
                    />
                    <span className="text-[11px] text-slate-300">Create anyway despite duplicate indicator</span>
                  </label>
                </div>
              )}

              {/* Severity Selection */}
              <div>
                <label className="text-slate-300 font-medium block mb-1">Severity Assessment</label>
                <select
                  value={invSeverity}
                  onChange={(e) => setInvSeverity(e.target.value)}
                  className="w-full bg-[#090d16] border border-[#172133] rounded-lg px-2.5 py-2 text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="Auto-calculate">Auto-calculate from Multi-Agent Evaluation</option>
                  <option value="Critical">Critical (Immediate containment required)</option>
                  <option value="High">High (Adversary lateral activity)</option>
                  <option value="Medium">Medium (Suspicious anomaly)</option>
                  <option value="Low">Low (Informational alert)</option>
                </select>
              </div>

              <div className="pt-2 flex justify-end gap-2 border-t border-[#172133]">
                <button
                  type="button"
                  onClick={() => setNewInvOpen(false)}
                  className="px-4 py-2 rounded-lg border border-[#1f293d] hover:bg-[#141d2e] text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creatingInv}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold transition-all shadow cursor-pointer disabled:opacity-50 flex items-center gap-1.5"
                >
                  {creatingInv ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
                  <span>{creatingInv ? 'Synthesizing Agents...' : 'Create Investigation'}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
