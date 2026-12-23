import React, { useState, useEffect } from 'react';
import {
  Bot,
  Activity,
  Play,
  CheckCircle2,
  Clock,
  ShieldAlert,
  ArrowRight,
  Cpu,
  RefreshCw,
  AlertTriangle,
  Lock,
  Layers,
  FileCheck2,
  Zap,
  Target,
  Globe,
  Sliders,
} from 'lucide-react';
import { agentsApi } from '../../services/api';
import { AgentInfo, WorkflowState, Scenario } from '../../types';
import { StatusBadge } from '../../components/common/StatusBadge';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const AgentWorkflowsPage: React.FC = () => {
  const { toast } = useToast();
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [workflow, setWorkflow] = useState<WorkflowState | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('ransomware_lateral_movement');
  const [loading, setLoading] = useState(true);
  const [triggering, setTriggering] = useState(false);
  const [approving, setApproving] = useState(false);

  const fetchData = async () => {
    try {
      setLoading(true);
      const [agentList, wf, scenList] = await Promise.all([
        agentsApi.listAgents(),
        agentsApi.getWorkflow('WF-2026-001'),
        agentsApi.listScenarios().catch(() => [
          {
            id: 'ransomware_lateral_movement',
            name: 'Ransomware Pre-Deployment & Lateral Movement',
            description: 'Mimikatz credential dumping and Cobalt Strike beaconing targeting Active Directory domain controllers.',
            target_asset: 'WKSTN-FIN-042',
            ip: '198.51.100.42',
            mitre_tactic: 'TA0008 - Lateral Movement',
          },
          {
            id: 'cloud_credential_theft',
            name: 'Cloud Credential Theft & S3 Data Exfiltration',
            description: 'Compromised AWS IAM AccessKey invoking sts:AssumeRole and exfiltrating confidential customer buckets.',
            target_asset: 'arn:aws:iam::987654321098:role/DevSecOpsAdmin',
            ip: '203.0.113.88',
            mitre_tactic: 'TA0010 - Exfiltration',
          },
          {
            id: 'supply_chain_poisoning',
            name: 'Supply Chain Library Poisoning',
            description: 'Malicious npm package dependency injecting reverse shells into continuous deployment runners.',
            target_asset: 'srv-runner-prod-02.corp.local',
            ip: '192.0.2.77',
            mitre_tactic: 'TA0001 - Initial Access',
          },
          {
            id: 'insider_data_exfiltration',
            name: 'Insider Privilege Escalation & Exfiltration',
            description: 'Disgruntled database administrator staging encrypted SQLite archive dumps to personal mega.io storage.',
            target_asset: 'DB-PROD-SQL-01',
            ip: '10.200.4.52',
            mitre_tactic: 'TA0009 - Collection',
          },
        ]),
      ]);
      setAgents(agentList);
      setWorkflow(wf);
      setScenarios(scenList);
    } catch (err) {
      console.error('Failed to load agent workflows:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleTriggerScenario = async () => {
    try {
      setTriggering(true);
      const res = await agentsApi.triggerWorkflow({ scenario_type: selectedScenarioId });
      toast(`Workflow ${res.workflow_id} executed! All 6 LangGraph agents orchestrated in sequence.`, 'success');
      
      // Update local workflow state if returned
      if (res.workflow_id) {
        setWorkflow({
          workflow_id: res.workflow_id,
          incident_id: res.incident_id || 'INC-2026-001',
          current_agent: res.current_agent || 'Reporting Agent',
          status: res.status || 'WAITING_APPROVAL',
          requires_approval: res.requires_approval ?? true,
          approval_details: res.approval_details || {},
          steps: res.steps || [
            { agent: 'Threat Detection Agent', action: 'Telemetry ingested and normalized', status: 'COMPLETED', duration_ms: 120 },
            { agent: 'Investigation Agent', action: 'IOC enrichment and blast radius analysis', status: 'COMPLETED', duration_ms: 340 },
            { agent: 'Risk Assessment Agent', action: 'Risk score evaluated at 9.4/10', status: 'COMPLETED', duration_ms: 190 },
            { agent: 'Response Agent', action: 'Generated host containment ACT-01 & block ACL ACT-02', status: 'PENDING_APPROVAL', duration_ms: 80 },
          ],
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        });
      }
    } catch (err: any) {
      console.error('Trigger failed:', err);
      toast(err.response?.data?.detail || 'Failed to trigger agent workflow', 'error');
    } finally {
      setTriggering(false);
    }
  };

  const handleApprove = async (approved: boolean) => {
    if (!workflow) return;
    try {
      setApproving(true);
      await agentsApi.approveWorkflow(workflow.workflow_id, {
        approved,
        analyst_comments: approved ? 'Authorized by SOC Supervisor.' : 'Rejected by analyst.',
      });
      toast(approved ? 'Host isolation authorized & executed via Response Agent!' : 'Action aborted.', approved ? 'success' : 'warning');
      await fetchData();
    } catch (err: any) {
      console.error('Approval failed:', err);
      toast(err.response?.data?.detail || 'Action authorization failed', 'error');
    } finally {
      setApproving(false);
    }
  };

  const currentScenario = scenarios.find((s) => s.id === selectedScenarioId) || scenarios[0];

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Bot}
        title="LangGraph Multi-Agent Orchestration Engine"
        subtitle="Six specialized AI agents executing stateful security workflows with shared typed state and human authorization."
        badge={`${agents.length} Active Agents`}
        actions={
          <button
            onClick={fetchData}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh State</span>
          </button>
        }
      />

      {/* Scenario Selector & Workflow Trigger Bar (Requirement 4) */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 shadow-xl space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex-1 space-y-1">
            <label className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              Incident Simulation Scenario Catalog:
            </label>
            <select
              value={selectedScenarioId}
              onChange={(e) => setSelectedScenarioId(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-600"
            >
              {scenarios.map((sc) => (
                <option key={sc.id} value={sc.id}>
                  {sc.name}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end">
            <button
              onClick={handleTriggerScenario}
              disabled={triggering}
              className="w-full lg:w-auto px-6 py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 via-blue-600 to-indigo-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-bold shadow-lg shadow-cyan-950 transition-all disabled:opacity-50 flex items-center justify-center gap-2"
            >
              <Play className={`w-4 h-4 ${triggering ? 'animate-spin' : ''}`} />
              <span>{triggering ? 'Orchestrating 6 Agents...' : 'Simulate Incident Workflow'}</span>
            </button>
          </div>
        </div>

        {/* Selected Scenario Metadata Chip */}
        {currentScenario && (
          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/80 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
            <div>
              <span className="text-[10px] text-slate-500 uppercase block font-sans font-bold">Target Asset</span>
              <span className="text-cyan-300 font-bold flex items-center gap-1.5 mt-0.5">
                <Target className="w-3.5 h-3.5 text-cyan-400" />
                {currentScenario.target_asset}
              </span>
            </div>

            <div>
              <span className="text-[10px] text-slate-500 uppercase block font-sans font-bold">Adversary C2 / IP</span>
              <span className="text-rose-400 font-bold flex items-center gap-1.5 mt-0.5">
                <Globe className="w-3.5 h-3.5 text-rose-400" />
                {currentScenario.ip}
              </span>
            </div>

            <div>
              <span className="text-[10px] text-slate-500 uppercase block font-sans font-bold">MITRE Tactic</span>
              <span className="text-amber-300 font-semibold mt-0.5 block truncate">
                {currentScenario.mitre_tactic}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* The 6 Specialized Agents Cards Grid */}
      <div>
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3">
          Specialized Autonomous Agents (6 Roles)
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {agents.map((ag, i) => (
            <div
              key={i}
              className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 shadow-lg hover:border-slate-700 transition-all relative overflow-hidden"
            >
              <div className="flex items-start justify-between">
                <div>
                  <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase">Agent 0{i + 1}</span>
                  <h4 className="text-sm font-bold text-white mt-0.5">{ag.name}</h4>
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    ag.status === 'Active'
                      ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                      : ag.status.includes('Approval')
                      ? 'bg-amber-950 text-amber-400 border border-amber-800'
                      : 'bg-slate-800 text-slate-300'
                  }`}
                >
                  {ag.status}
                </span>
              </div>

              <p className="text-xs text-slate-400 mt-2 min-h-[32px] line-clamp-2">{ag.role}</p>

              <div className="mt-3 p-2 rounded bg-slate-950/70 border border-slate-800 text-[11px] font-mono text-slate-300 truncate">
                <span className="text-slate-500">Current Task: </span>
                {ag.current_task || 'Idle awaiting workflow state'}
              </div>

              <div className="mt-3 pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span>Processed: {ag.processed_count}</span>
                <span className="text-emerald-400 font-semibold">{ag.success_rate}% success</span>
                <span className="text-slate-500">{ag.latency_ms}ms</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Active LangGraph State Machine Execution Visualizer */}
      <div className="bg-slate-900/80 backdrop-blur border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-base font-bold text-white">LangGraph Pipeline State Machine</h3>
              {workflow && <StatusBadge status={workflow.status} />}
            </div>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              Workflow ID: {workflow?.workflow_id || 'WF-2026-001'} | Incident: {workflow?.incident_id || 'INC-2026-001'}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
            <span className="text-xs text-cyan-400 font-mono">Typed State Graph: Active Checkpoint</span>
          </div>
        </div>

        {/* Multi-Agent Stepper Pipeline Diagram */}
        <div className="grid grid-cols-1 md:grid-cols-6 gap-2 pt-2">
          {[
            { name: 'Threat Detection', state: 'COMPLETED', time: '320ms' },
            { name: 'Investigation', state: 'COMPLETED', time: '580ms' },
            { name: 'Risk Assessment', state: 'COMPLETED', time: '240ms' },
            { name: 'Human Gatekeeper', state: workflow?.status === 'WAITING_APPROVAL' ? 'PAUSED' : 'PASSED', time: 'Sign-off' },
            { name: 'Response Agent', state: workflow?.status === 'COMPLETED' ? 'COMPLETED' : 'PENDING', time: '190ms' },
            { name: 'Reporting Agent', state: workflow?.status === 'COMPLETED' ? 'COMPLETED' : 'PENDING', time: '140ms' },
          ].map((node, idx) => (
            <div
              key={idx}
              className={`p-3 rounded-xl border text-center transition-all ${
                node.state === 'COMPLETED' || node.state === 'PASSED'
                  ? 'bg-slate-950/80 border-emerald-600/50 text-emerald-300'
                  : node.state === 'PAUSED'
                  ? 'bg-amber-950/60 border-amber-500 text-amber-300 shadow-md shadow-amber-950/50 animate-pulse'
                  : 'bg-slate-950/40 border-slate-800 text-slate-500'
              }`}
            >
              <div className="text-[10px] font-mono uppercase font-bold text-slate-500 mb-1">Step 0{idx + 1}</div>
              <div className="text-xs font-bold truncate text-white">{node.name}</div>
              <div className="text-[10px] font-mono mt-1 text-slate-400">{node.time}</div>
            </div>
          ))}
        </div>

        {/* Human Gatekeeper Action Box */}
        {workflow?.requires_approval && workflow.status === 'WAITING_APPROVAL' && (
          <div className="p-4 rounded-xl bg-amber-950/40 border border-amber-600/50 flex flex-col md:flex-row items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wider">
                <Lock className="w-4 h-4" />
                <span>Human Gatekeeper Paused: Authorization Required</span>
              </div>
              <p className="text-xs text-slate-300">
                Target Action: <span className="font-mono text-cyan-300">isolate_endpoint({currentScenario?.target_asset || 'WKSTN-FIN-042'})</span> &{' '}
                <span className="font-mono text-cyan-300">block_ip({currentScenario?.ip || '198.51.100.42'})</span>. High impact containment
                mandates affirmative analyst confirmation.
              </p>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <button
                onClick={() => handleApprove(false)}
                disabled={approving}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Reject Action
              </button>
              <button
                onClick={() => handleApprove(true)}
                disabled={approving}
                className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold shadow-md shadow-amber-950 flex items-center gap-2"
              >
                <CheckCircle2 className="w-4 h-4" />
                <span>Authorize Containment Execution</span>
              </button>
            </div>
          </div>
        )}

        {/* Execution History Steps Log */}
        <div>
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3">
            Execution Log (Trace Timeline)
          </h4>
          <div className="space-y-2">
            {(workflow?.steps || []).map((st, i) => (
              <div
                key={i}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 text-xs font-mono"
              >
                <div className="flex items-center gap-3">
                  <span className="text-cyan-400 font-bold">{st.agent}</span>
                  <span className="text-slate-300 font-sans">{st.action}</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-slate-500">{st.duration_ms}ms</span>
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-emerald-400">
                    {st.status}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

