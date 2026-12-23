import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  FileSearch,
  ShieldAlert,
  Clock,
  UserCheck,
  Flame,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Shield,
  Bot,
  Activity,
  Layers,
  Sparkles,
  Lock,
  GitGraph,
  ThumbsUp,
  ThumbsDown,
  Star,
  MessageSquare,
  Send,
  CheckSquare,
  XCircle,
  FileText,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import { incidentsApi, agentsApi, feedbackApi } from '../../services/api';
import { Incident, InvestigationNote } from '../../types';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import { StatusBadge } from '../../components/common/StatusBadge';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';
import { useAuth } from '../../context/AuthContext';

export const IncidentsPage: React.FC = () => {
  const { user } = useAuth();
  const { success, error, info } = useToast();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [loading, setLoading] = useState(true);
  const [authorizedMeta, setAuthorizedMeta] = useState<Record<string, { user: string; time: string }>>({});
  const [activeTab, setActiveTab] = useState<'timeline' | 'notes' | 'actions' | 'graph' | 'feedback'>('timeline');

  // Investigation Notes state
  const [notes, setNotes] = useState<InvestigationNote[]>([]);
  const [newNoteText, setNewNoteText] = useState('');
  const [noteAuthor, setNoteAuthor] = useState('Senior SOC Analyst');
  const [submittingNote, setSubmittingNote] = useState(false);

  // Response Actions Gate state
  const [dryRunMode, setDryRunMode] = useState(false);
  const [actionStatuses, setActionStatuses] = useState<Record<string, { status: string; detail?: string }>>({});
  const [actionProcessing, setActionProcessing] = useState<string | null>(null);

  // Feedback form state
  const [feedbackPositive, setFeedbackPositive] = useState(true);
  const [feedbackRating, setFeedbackRating] = useState(5);
  const [feedbackNotes, setFeedbackNotes] = useState('');
  const [feedbackSubmitted, setFeedbackSubmitted] = useState(false);

  const fetchIncidents = async () => {
    try {
      setLoading(true);
      const data = await incidentsApi.listIncidents();
      setIncidents(data);
      if (data.length > 0 && !selectedIncident) {
        setSelectedIncident(data[0]);
      }
    } catch (err) {
      console.error('Failed to load incidents:', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchNotes = async (incId: string) => {
    try {
      const data = await incidentsApi.getNotes(incId);
      setNotes(data);
    } catch (err) {
      console.error('Failed to load notes:', err);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  useEffect(() => {
    if (selectedIncident) {
      fetchNotes(selectedIncident.incident_id);
    }
  }, [selectedIncident]);

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !newNoteText.trim()) return;

    try {
      setSubmittingNote(true);
      const created = await incidentsApi.addNote(selectedIncident.incident_id, newNoteText.trim(), noteAuthor);
      setNotes((prev) => [created, ...prev]);
      setNewNoteText('');
      success('Investigation note recorded in audit log!');
    } catch (err) {
      error('Failed to submit note');
    } finally {
      setSubmittingNote(false);
    }
  };

  const handleApproveAction = async (actionId: string, actionName: string) => {
    if (!selectedIncident) return;
    try {
      setActionProcessing(actionId);
      await incidentsApi.approveAction(selectedIncident.incident_id, actionId, dryRunMode);
      setActionStatuses((prev) => ({
        ...prev,
        [actionId]: {
          status: dryRunMode ? 'DRY_RUN_PASSED' : 'EXECUTED',
          detail: dryRunMode ? 'Dry-run validated simulated safety constraints.' : 'Action executed via SOAR / MCP integration.',
        },
      }));
      success(`Action ${actionName} (${actionId}) authorized and ${dryRunMode ? 'simulated (Dry Run)' : 'executed'}!`);
      await fetchIncidents();
    } catch (err) {
      error('Action approval failed');
    } finally {
      setActionProcessing(null);
    }
  };

  const handleRejectAction = async (actionId: string, actionName: string) => {
    if (!selectedIncident) return;
    try {
      setActionProcessing(actionId);
      await incidentsApi.rejectAction(selectedIncident.incident_id, actionId, 'Rejected by lead incident commander');
      setActionStatuses((prev) => ({
        ...prev,
        [actionId]: {
          status: 'REJECTED',
          detail: 'Action discarded by human supervisor.',
        },
      }));
      info(`Action ${actionName} (${actionId}) rejected and archived.`);
    } catch (err) {
      error('Action rejection failed');
    } finally {
      setActionProcessing(null);
    }
  };

  const handleAuthorizeContainment = async () => {
    if (!selectedIncident) return;
    try {
      await incidentsApi.approveAction(selectedIncident.incident_id, 'ACT-01', false);
      const authUser = user?.full_name || 'David Miller';
      const authTime = new Date().toLocaleTimeString();
      setAuthorizedMeta((prev) => ({
        ...prev,
        [selectedIncident.incident_id]: { user: authUser, time: authTime },
      }));
      success(`Active containment authorized for ${selectedIncident.incident_id}!`);
      setSelectedIncident((prev) => (prev ? { ...prev, status: 'Containment' } : prev));
      await fetchIncidents();
    } catch (err) {
      error('Failed to authorize containment');
    }
  };

  const handleFeedbackSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident) return;

    try {
      await feedbackApi.submitFeedback({
        target_type: 'incident',
        target_id: selectedIncident.incident_id,
        is_positive: feedbackPositive,
        rating: feedbackRating,
        feedback_notes: feedbackNotes || 'Analyst verified incident timeline and correlation findings.',
      });
      setFeedbackSubmitted(true);
      setTimeout(() => setFeedbackSubmitted(false), 4000);
    } catch (err) {
      console.error('Failed to submit feedback:', err);
    }
  };

  return (
    <div className="space-y-6">
      {/* Standard Header Pattern (Requirement 3) */}
      <PageHeader
        icon={FileSearch}
        title="Incidents & Multi-Agent Investigation Workbench"
        subtitle="Attack timeline reconstruction, entity graphs, and human-in-the-loop response."
        badge={
          <span className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-400">
            Total Cases: {incidents.length}
          </span>
        }
      />

      {/* Main Grid: Incident List on left, Deep Investigation on right */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Incident Queue List */}
        <div className="lg:col-span-5 space-y-3">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">Active Incident Queue</h3>

          <div className="space-y-2.5">
            {incidents.map((inc) => (
              <div
                key={inc.id}
                onClick={() => setSelectedIncident(inc)}
                className={`p-4 rounded-xl border transition-all cursor-pointer ${
                  selectedIncident?.id === inc.id
                    ? 'bg-gradient-to-r from-slate-900 via-slate-900/90 to-cyan-950/40 border-cyan-700/80 shadow-md shadow-cyan-950/40'
                    : 'bg-slate-900/70 border-slate-800/80 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-mono font-bold text-cyan-400">{inc.incident_id}</span>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={inc.severity || 'Not assessed'} />
                    <StatusBadge status={inc.status} />
                  </div>
                </div>

                <h4 className="text-sm font-semibold text-white leading-snug line-clamp-2">{inc.title}</h4>

                <div className="mt-3 flex items-center justify-between text-xs text-slate-400 font-mono">
                  <span>Analyst: {inc.assigned_analyst}</span>
                  <span className="text-rose-400 font-bold">
                    Risk: {inc.risk_score != null && inc.status !== 'New'
                      ? `${Math.round((inc.risk_score <= 10 && inc.risk_score > 0 ? inc.risk_score * 10 : inc.risk_score))}/100`
                      : '--'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Deep Investigation Dossier */}
        <div className="lg:col-span-7 bg-slate-900/80 backdrop-blur border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-6">
          {selectedIncident ? (
            <>
              {/* Dossier Header */}
              <div className="border-b border-slate-800 pb-4">
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-950/60 px-2.5 py-1 rounded border border-cyan-800/40">
                      {selectedIncident.incident_id}
                    </span>
                    <SeverityBadge severity={selectedIncident.severity || 'Not assessed'} />
                    <StatusBadge status={selectedIncident.status} />
                  </div>

                  <div className="text-right flex items-center gap-3">
                    <Link
                      to={`/incidents/${selectedIncident.incident_id}`}
                      className="text-xs font-semibold px-3 py-1.5 rounded-lg bg-cyan-950 text-cyan-300 border border-cyan-700/50 hover:bg-cyan-900/50 flex items-center gap-1.5 transition-colors"
                    >
                      <Bot className="w-3.5 h-3.5 text-cyan-400" />
                      Agent Pipeline &rarr;
                    </Link>
                    <div>
                      <span className="text-[10px] text-slate-400 uppercase font-bold block">Assigned Analyst</span>
                      <span className="text-xs font-medium text-slate-200">{selectedIncident.assigned_analyst}</span>
                    </div>
                  </div>
                </div>

                <h2 className="text-lg font-bold text-white mt-2">{selectedIncident.title}</h2>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">{selectedIncident.description}</p>
              </div>

              {/* AI Investigation Summary */}
              <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-cyan-400 flex items-center gap-1.5 uppercase tracking-wider">
                    <Bot className="w-4 h-4" />
                    AI Investigation Agent Correlation Summary
                  </span>
                  <span className="text-[10px] text-slate-500 font-mono">MITRE ATT&CK Correlated</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {selectedIncident.ai_investigation_summary ||
                    'Multi-agent cross-correlation confirmed initial ingress via phishing credential harvest, leading to privilege escalation on WKSTN-FIN-042 and remote WinRM lateral movement targeting domain controller SRV-DC-01.'}
                </p>
                {selectedIncident.attack_vector && (
                  <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
                    <span className="text-slate-500">Attack Vector: </span>
                    <span className="text-amber-300">{selectedIncident.attack_vector}</span>
                  </div>
                )}
              </div>

              {/* View Tabs: Timeline vs Notes vs Actions vs Graph vs Feedback */}
              <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-2">
                <button
                  onClick={() => setActiveTab('timeline')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'timeline'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800/60'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Clock className="w-3.5 h-3.5" />
                  <span>Timeline</span>
                </button>

                <button
                  onClick={() => setActiveTab('notes')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'notes'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800/60'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <MessageSquare className="w-3.5 h-3.5" />
                  <span>Investigation Notes ({notes.length})</span>
                </button>

                <button
                  onClick={() => setActiveTab('actions')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'actions'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800/60'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-amber-400" />
                  <span>Response Actions Gate</span>
                </button>

                <button
                  onClick={() => setActiveTab('graph')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'graph'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800/60'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <GitGraph className="w-3.5 h-3.5" />
                  <span>Attack Graph</span>
                </button>

                <button
                  onClick={() => setActiveTab('feedback')}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                    activeTab === 'feedback'
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800/60'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <ThumbsUp className="w-3.5 h-3.5" />
                  <span>Analyst Feedback</span>
                </button>
              </div>

              {/* Tab 1: Chronological Incident Timeline */}
              {activeTab === 'timeline' && (
                <div className="space-y-3 relative before:absolute before:inset-0 before:left-3 before:w-0.5 before:bg-slate-800">
                  {selectedIncident.timeline?.map((step, idx) => (
                    <div key={idx} className="relative flex items-start gap-4 pl-8 text-xs">
                      <span className="absolute left-2 top-1.5 w-2.5 h-2.5 rounded-full bg-cyan-500 ring-4 ring-slate-900" />
                      <div className="flex-1 p-2.5 rounded-lg bg-slate-950/80 border border-slate-800/80">
                        <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 mb-1">
                          <span className="text-cyan-400 font-semibold">{step.agent}</span>
                          <span>{new Date(step.timestamp).toLocaleTimeString()}</span>
                        </div>
                        <p className="text-slate-300">{step.event}</p>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* Tab: Investigation Notes (Input & Audit Trail) */}
              {activeTab === 'notes' && (
                <div className="space-y-4">
                  {/* Submit Note Form */}
                  <form onSubmit={handleAddNote} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                    <div className="flex items-center justify-between">
                      <h4 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-1.5">
                        <FileText className="w-4 h-4 text-cyan-400" />
                        Add Incident Investigation Note
                      </h4>
                      <input
                        type="text"
                        value={noteAuthor}
                        onChange={(e) => setNoteAuthor(e.target.value)}
                        placeholder="Author Name"
                        className="bg-slate-900 border border-slate-700 rounded px-2.5 py-1 text-slate-200 text-xs font-mono"
                      />
                    </div>

                    <textarea
                      rows={3}
                      value={newNoteText}
                      onChange={(e) => setNewNoteText(e.target.value)}
                      placeholder="Add forensic observations, sandbox findings, or containment instructions..."
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-600"
                    />

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={submittingNote || !newNoteText.trim()}
                        className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-all disabled:opacity-50 flex items-center gap-1.5 shadow"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>{submittingNote ? 'Recording...' : 'Record Note'}</span>
                      </button>
                    </div>
                  </form>

                  {/* Notes List */}
                  <div className="space-y-2">
                    <h5 className="text-[10px] font-mono uppercase font-bold text-slate-500">
                      Chronological Investigation Log ({notes.length} entries)
                    </h5>
                    {notes.length === 0 ? (
                      <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 text-center text-slate-500 text-xs">
                        No investigation notes recorded for this case yet.
                      </div>
                    ) : (
                      notes.map((n) => (
                        <div key={n.id} className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 space-y-1 text-xs">
                          <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
                            <span className="text-cyan-400 font-bold">{n.author}</span>
                            <span>{new Date(n.created_at).toLocaleString()}</span>
                          </div>
                          <p className="text-slate-300 font-sans leading-relaxed">{n.note_text}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {/* Tab: Proposed Response Actions Gate (Human-in-the-Loop) */}
              {activeTab === 'actions' && (
                <div className="space-y-4">
                  {/* Gate Control Bar */}
                  <div className="p-4 rounded-xl bg-amber-950/30 border border-amber-800/50 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2 text-amber-400 font-bold uppercase tracking-wider">
                        <Lock className="w-4 h-4" />
                        <span>Safety Gatekeeper: Explicit Analyst Sign-off Required</span>
                      </div>
                      <p className="text-slate-300 text-[11px]">
                        High-impact containment tools will never fire automatically without affirmative authorization.
                      </p>
                    </div>

                    <label className="flex items-center gap-2 bg-slate-900 border border-slate-700 px-3 py-1.5 rounded-lg cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dryRunMode}
                        onChange={(e) => setDryRunMode(e.target.checked)}
                        className="accent-cyan-500"
                      />
                      <span className="font-mono text-slate-200 text-xs">Dry-Run Simulation Mode</span>
                    </label>
                  </div>

                  {/* Actions Grid */}
                  <div className="space-y-3">
                    {[
                      {
                        action_id: 'ACT-01',
                        tool_name: 'isolate_endpoint',
                        target: selectedIncident.affected_assets?.[0] || 'WKSTN-FIN-042.corp.local',
                        description: 'Disables network interfaces via EDR host isolation policy, permitting only SOC remediation traffic.',
                        high_impact: true,
                      },
                      {
                        action_id: 'ACT-02',
                        tool_name: 'block_c2_traffic',
                        target: selectedIncident.indicators?.[0] || '198.51.100.42',
                        description: 'Pushes automated dynamic drop ACL to Palo Alto & Fortinet perimeter firewalls.',
                        high_impact: true,
                      },
                      {
                        action_id: 'ACT-03',
                        tool_name: 'revoke_credentials',
                        target: 'jdoe_admin@corp.local',
                        description: 'Terminates active Kerberos tickets and resets Active Directory user credentials.',
                        high_impact: false,
                      },
                    ].map((act) => {
                      const state = actionStatuses[act.action_id];
                      const isPending = actionProcessing === act.action_id;

                      return (
                        <div
                          key={act.action_id}
                          className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs"
                        >
                          <div className="flex items-start justify-between">
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-bold text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40">
                                  {act.action_id}
                                </span>
                                <span className="text-white font-bold font-mono text-sm">{act.tool_name}</span>
                                {act.high_impact && (
                                  <span className="px-2 py-0.5 rounded text-[10px] bg-rose-950 text-rose-300 font-bold border border-rose-800">
                                    HIGH IMPACT
                                  </span>
                                )}
                              </div>
                              <p className="text-slate-400 mt-1">{(act as any).action_title || act.description}</p>
                              <div className="mt-1 font-mono text-[11px] text-slate-500">
                                Target: <strong className="text-cyan-300">{act.target}</strong>
                              </div>
                            </div>

                            <div>
                              {state ? (
                                <span
                                  className={`px-2.5 py-1 rounded text-xs font-bold font-mono ${
                                    state.status === 'EXECUTED'
                                      ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                                      : state.status === 'DRY_RUN_PASSED'
                                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                                      : 'bg-rose-950 text-rose-400 border border-rose-800'
                                  }`}
                                >
                                  {state.status}
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-900 text-amber-400 border border-amber-800/60">
                                  AWAITING APPROVAL
                                </span>
                              )}
                            </div>
                          </div>

                          {state?.detail && (
                            <div className="p-2 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300">
                              Audit Result: {state.detail}
                            </div>
                          )}

                          <div className="pt-2 border-t border-slate-800 flex items-center justify-end gap-2">
                            <button
                              type="button"
                              onClick={() => handleRejectAction(act.action_id, act.tool_name)}
                              disabled={isPending || state?.status === 'REJECTED'}
                              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-rose-400 border border-slate-800 hover:border-rose-900 text-xs font-semibold disabled:opacity-50 flex items-center gap-1.5"
                            >
                              <XCircle className="w-3.5 h-3.5" />
                              <span>Reject</span>
                            </button>

                            <button
                              type="button"
                              onClick={() => handleApproveAction(act.action_id, act.tool_name)}
                              disabled={isPending || state?.status === 'EXECUTED'}
                              className="px-4 py-1.5 rounded-lg bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-bold text-xs disabled:opacity-50 flex items-center gap-1.5 shadow-md shadow-emerald-950"
                            >
                              {isPending ? (
                                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                              ) : (
                                <CheckSquare className="w-3.5 h-3.5" />
                              )}
                              <span>{dryRunMode ? 'Simulate (Dry Run)' : 'Approve & Execute'}</span>
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Tab 2: Attack & Entity Relationship Graph (Neo4j Graph Pattern Explorer) */}
              {activeTab === 'graph' && (
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-4">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-slate-400 uppercase font-bold text-[10px]">
                      Neo4j Attack Pattern & Blast Radius Graph
                    </span>
                    <span className="text-cyan-400 text-[10px]">5 Nodes • 4 Directed Edges</span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-5 gap-2 text-center text-xs">
                    <div className="p-3 rounded-xl bg-slate-900 border border-rose-800/60 text-rose-300 font-mono">
                      <span className="text-[10px] text-slate-500 block">Patient Zero Host</span>
                      <span className="font-bold text-xs">WKSTN-FIN-042</span>
                    </div>

                    <div className="flex items-center justify-center text-slate-500 text-xs">
                      <ArrowRight className="w-4 h-4 text-cyan-400 animate-pulse" />
                    </div>

                    <div className="p-3 rounded-xl bg-slate-900 border border-amber-800/60 text-amber-300 font-mono">
                      <span className="text-[10px] text-slate-500 block">Compromised Admin</span>
                      <span className="font-bold text-xs">jdoe_admin</span>
                    </div>

                    <div className="flex items-center justify-center text-slate-500 text-xs">
                      <ArrowRight className="w-4 h-4 text-cyan-400 animate-pulse" />
                    </div>

                    <div className="p-3 rounded-xl bg-slate-900 border border-rose-600 text-white font-mono shadow-md shadow-rose-950">
                      <span className="text-[10px] text-rose-400 block font-bold">Target Domain Controller</span>
                      <span className="font-bold text-xs">SRV-DC-01</span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800 text-[11px] font-mono text-slate-400 flex items-center justify-between">
                    <span>External C2 Egress: <strong className="text-cyan-300">198.51.100.42 (Cobalt Strike)</strong></span>
                    <span>Lateral Movement Protocol: <strong className="text-amber-300">WinRM / WMI</strong></span>
                  </div>
                </div>
              )}

              {/* Tab 3: Human Review & Feedback Loop */}
              {activeTab === 'feedback' && (
                <form onSubmit={handleFeedbackSubmit} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-4 text-xs">
                  <div>
                    <h4 className="text-xs font-bold text-white uppercase tracking-wider">
                      Human Analyst Review & Feedback Loop (Layer 9)
                    </h4>
                    <p className="text-slate-400 text-[11px] mt-0.5">
                      Submit feedback to continuously calibrate model accuracy, reduce hallucination, and improve agent playbooks.
                    </p>
                  </div>

                  {feedbackSubmitted && (
                    <div className="p-2.5 rounded-lg bg-emerald-950 text-emerald-300 border border-emerald-800 font-medium">
                      Feedback successfully recorded in governance audit log!
                    </div>
                  )}

                  <div className="flex items-center gap-4">
                    <label className="text-slate-400 font-bold">Was the AI Investigation Accurate?</label>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setFeedbackPositive(true)}
                        className={`p-2 rounded-lg border transition-colors flex items-center gap-1.5 ${
                          feedbackPositive ? 'bg-emerald-950 text-emerald-300 border-emerald-700' : 'bg-slate-900 text-slate-400 border-slate-800'
                        }`}
                      >
                        <ThumbsUp className="w-3.5 h-3.5" />
                        <span>Accurate</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => setFeedbackPositive(false)}
                        className={`p-2 rounded-lg border transition-colors flex items-center gap-1.5 ${
                          !feedbackPositive ? 'bg-rose-950 text-rose-300 border-rose-700' : 'bg-slate-900 text-slate-400 border-slate-800'
                        }`}
                      >
                        <ThumbsDown className="w-3.5 h-3.5" />
                        <span>Inaccurate</span>
                      </button>
                    </div>
                  </div>

                  <div>
                    <label className="text-slate-400 font-bold block mb-1">Analyst Notes & Correction Details</label>
                    <textarea
                      rows={3}
                      value={feedbackNotes}
                      onChange={(e) => setFeedbackNotes(e.target.value)}
                      placeholder="e.g. Verified mimicry technique T1003.001. Risk score 9.4 accurately reflects enterprise exposure."
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 text-xs font-mono focus:outline-none focus:border-cyan-600"
                    />
                  </div>

                  <button
                    type="submit"
                    className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs"
                  >
                    Submit Analyst Feedback
                  </button>
                </form>
              )}

              {/* Human-in-the-loop Response Authorization Gate (Requirement 17) */}
              <div className="pt-4 border-t border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-4">
                <div className="flex items-center gap-2 text-xs text-amber-300">
                  <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>High-impact host isolation requires affirmative analyst sign-off.</span>
                </div>

                <div className="flex items-center gap-3 w-full sm:w-auto">
                  {selectedIncident.status === 'Containment' ||
                  selectedIncident.status === 'Contained' ||
                  selectedIncident.status === 'Resolved' ||
                  authorizedMeta[selectedIncident.incident_id] ? (
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-emerald-950/80 border border-emerald-500/40 text-xs text-emerald-300 font-mono">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span>
                        Authorized by{' '}
                        {authorizedMeta[selectedIncident.incident_id]?.user ||
                          user?.full_name ||
                          'David Miller'}{' '}
                        at{' '}
                        {authorizedMeta[selectedIncident.incident_id]?.time ||
                          'Today, 09:26 UTC'}
                      </span>
                    </div>
                  ) : (
                    <button
                      onClick={handleAuthorizeContainment}
                      className="w-full sm:w-auto px-4 py-2 rounded-lg bg-gradient-to-r from-amber-600 to-amber-500 hover:from-amber-500 hover:to-amber-400 text-slate-950 font-bold text-xs shadow-md shadow-amber-950 flex items-center justify-center gap-2 cursor-pointer"
                    >
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Authorize Endpoint Isolation</span>
                    </button>
                  )}
                </div>
              </div>
            </>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-xs">
              Select an incident from the queue to inspect details.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
