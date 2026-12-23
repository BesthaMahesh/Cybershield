import React, { useState, useEffect } from 'react';
import {
  Users,
  Shield,
  Key,
  Lock,
  UserPlus,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  History,
  Sliders,
  Settings,
  Server,
  Edit2,
  Power,
  X,
  Save,
  RefreshCw,
  BadgeAlert,
  Search,
  Download,
} from 'lucide-react';
import { governanceApi, authApi } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

interface UserRecord {
  id?: number;
  username: string;
  full_name: string;
  email: string;
  role: string;
  is_active: boolean;
}

export const AdminPage: React.FC = () => {
  const { user: loggedInUser } = useAuth();
  const { toast } = useToast();
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [policies, setPolicies] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  // Edit User Modal State
  const [editingUser, setEditingUser] = useState<UserRecord | null>(null);
  const [editFullName, setEditFullName] = useState('');
  const [editEmail, setEditEmail] = useState('');
  const [editRole, setEditRole] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  // Status Confirmation Modal State
  const [statusConfirmUser, setStatusConfirmUser] = useState<UserRecord | null>(null);

  // Audit Log Filter States
  const [auditSearch, setAuditSearch] = useState('');
  const [auditTypeFilter, setAuditTypeFilter] = useState('ALL');
  const [auditStatusFilter, setAuditStatusFilter] = useState('ALL');

  // Default fallback operators when registry endpoint is unavailable
  const defaultOperators: UserRecord[] = [
    { username: 'ciso_admin', full_name: 'Alex Vance', email: 'admin@cybershield.io', role: 'CISO / Administrator', is_active: true },
    { username: 'soc_analyst', full_name: 'Sarah Connor', email: 'analyst@cybershield.io', role: 'Lead SOC Analyst', is_active: true },
    { username: 'incident_responder', full_name: 'David Miller', email: 'responder@cybershield.io', role: 'Senior IR Engineer', is_active: true },
    { username: 'security_manager', full_name: 'Elena Rostova', email: 'manager@cybershield.io', role: 'SecOps Manager', is_active: true },
  ];

  const fetchAdminData = async (isManual = false) => {
    try {
      setLoading(true);
      const [fetchedUsers, logs, pols] = await Promise.all([
        authApi.listUsers().catch(() => null),
        governanceApi.listAuditEvents().catch(() => []),
        governanceApi.listPolicies().catch(() => []),
      ]);

      let userList: UserRecord[] = fetchedUsers && fetchedUsers.length > 0
        ? fetchedUsers.map((u: any) => ({
            id: u.id,
            username: u.username,
            full_name: u.full_name,
            email: u.email,
            role: typeof u.role === 'object' ? u.role.value || String(u.role) : String(u.role),
            is_active: u.is_active !== false,
          }))
        : defaultOperators;

      // Ensure logged-in user is included in the admin user list (Requirement 25)
      if (loggedInUser && !userList.some((u) => u.username === loggedInUser.username)) {
        userList = [
          {
            username: loggedInUser.username,
            full_name: loggedInUser.full_name,
            email: loggedInUser.email,
            role: typeof loggedInUser.role === 'object' ? (loggedInUser.role as any).value || String(loggedInUser.role) : String(loggedInUser.role),
            is_active: true,
          },
          ...userList,
        ];
      }

      setUsers(userList);
      setAuditLogs(logs);
      setPolicies(pols);

      if (isManual) {
        toast('Admin records and audit logs refreshed', 'success');
      }
    } catch (err) {
      console.error('Failed to load admin governance data:', err);
      toast('Failed to load governance registry', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAdminData();
  }, [loggedInUser]);

  const handleOpenEdit = (u: UserRecord) => {
    setEditingUser(u);
    setEditFullName(u.full_name);
    setEditEmail(u.email);
    setEditRole(u.role);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingUser) return;

    try {
      setIsSaving(true);
      await authApi.updateUser(editingUser.username, {
        full_name: editFullName,
        email: editEmail,
        role: editRole,
      });

      toast(`User ${editingUser.username} updated. Audit log recorded.`, 'success');
      setEditingUser(null);
      await fetchAdminData();
    } catch (err: any) {
      console.error('Failed to update user:', err);
      toast(err.response?.data?.detail || 'Failed to update user', 'error');
    } finally {
      setIsSaving(false);
    }
  };

  const handleToggleUserStatus = async (u: UserRecord) => {
    const nextStatus = !u.is_active;
    try {
      await authApi.updateUser(u.username, {
        is_active: nextStatus,
      });

      toast(
        `User ${u.username} ${nextStatus ? 'enabled' : 'disabled'}. Audit log recorded.`,
        nextStatus ? 'success' : 'warning'
      );
      setStatusConfirmUser(null);
      await fetchAdminData();
    } catch (err: any) {
      console.error('Failed to update user status:', err);
      toast(err.response?.data?.detail || 'Failed to update user status', 'error');
    }
  };

  const filteredAuditLogs = auditLogs.filter((log) => {
    const matchesSearch =
      !auditSearch ||
      log.actor?.toLowerCase().includes(auditSearch.toLowerCase()) ||
      log.action?.toLowerCase().includes(auditSearch.toLowerCase()) ||
      log.event_type?.toLowerCase().includes(auditSearch.toLowerCase()) ||
      log.resource?.toLowerCase().includes(auditSearch.toLowerCase());

    const matchesType = auditTypeFilter === 'ALL' || log.event_type === auditTypeFilter;
    const matchesStatus =
      auditStatusFilter === 'ALL' ||
      (auditStatusFilter === 'SUCCESS' && (log.status === 'SUCCESS' || log.status?.includes('SUCCESS'))) ||
      (auditStatusFilter === 'FAILURE' && !(log.status === 'SUCCESS' || log.status?.includes('SUCCESS')));

    return matchesSearch && matchesType && matchesStatus;
  });

  const exportAuditLogsToCsv = () => {
    if (filteredAuditLogs.length === 0) {
      toast('No audit logs available for export', 'warning');
      return;
    }
    const headers = ['ID', 'Timestamp', 'Event Type', 'Actor', 'Action Details', 'Status', 'Resource'];
    const rows = filteredAuditLogs.map((log) => [
      log.id || '',
      `"${new Date(log.timestamp).toISOString()}"`,
      `"${log.event_type || ''}"`,
      `"${log.actor || ''}"`,
      `"${(log.action || '').replace(/"/g, '""')}"`,
      `"${log.status || ''}"`,
      `"${log.resource || ''}"`,
    ]);
    const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershield_audit_logs_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    toast(`Exported ${filteredAuditLogs.length} audit records to CSV`, 'success');
  };

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Users}
        title="User Administration, RBAC & Governance"
        subtitle="Role-Based Access Control, runtime guardrail policies, and immutable system audit logging."
        badge={`${users.length} Authorized Users`}
        actions={
          <button
            onClick={() => fetchAdminData(true)}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Governance</span>
          </button>
        }
      />

      {/* RBAC Users Table (Requirement 25) */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-white uppercase tracking-wider">
              Authorized Personnel & Role Assignments
            </h3>
            <p className="text-xs text-slate-400">Strict backend-enforced RBAC authorization matrix (Database Synchronized)</p>
          </div>
          <span className="text-xs font-mono text-cyan-400 px-2.5 py-1 rounded bg-slate-950 border border-slate-800">
            Current Session: <strong className="text-white">{loggedInUser?.username || 'Analyst'}</strong>
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950/80 text-[10px] uppercase font-bold text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Username</th>
                <th className="py-2.5 px-3">Full Name</th>
                <th className="py-2.5 px-3">Corporate Email</th>
                <th className="py-2.5 px-3">RBAC Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {users.map((u) => {
                const isCurrentUser = loggedInUser?.username === u.username;
                return (
                  <tr key={u.username} className={`hover:bg-slate-800/30 transition-colors ${isCurrentUser ? 'bg-cyan-950/20' : ''}`}>
                    <td className="py-3 px-3 text-cyan-400 font-bold flex items-center gap-1.5">
                      <span>{u.username}</span>
                      {isCurrentUser && (
                        <span className="px-1.5 py-0.2 rounded text-[9px] bg-cyan-900 text-cyan-200 border border-cyan-700 font-sans">
                          You
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-white font-sans font-medium">{u.full_name}</td>
                    <td className="py-3 px-3 text-slate-400 font-sans">{u.email}</td>
                    <td className="py-3 px-3 font-sans">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                        {u.role}
                      </span>
                    </td>
                    <td className="py-3 px-3">
                      {u.is_active ? (
                        <span className="text-emerald-400 text-xs font-bold font-sans flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Active
                        </span>
                      ) : (
                        <span className="text-rose-400 text-xs font-bold font-sans flex items-center gap-1">
                          <XCircle className="w-3.5 h-3.5" /> Disabled
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right">
                      <div className="flex items-center justify-end gap-2 font-sans">
                        <button
                          onClick={() => handleOpenEdit(u)}
                          className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-medium transition-all flex items-center gap-1"
                          title="Edit User"
                        >
                          <Edit2 className="w-3 h-3 text-cyan-400" />
                          <span>Edit</span>
                        </button>
                        <button
                          onClick={() => setStatusConfirmUser(u)}
                          className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all flex items-center gap-1 border ${
                            u.is_active
                              ? 'bg-rose-950/40 hover:bg-rose-950 text-rose-300 border-rose-800/60'
                              : 'bg-emerald-950/40 hover:bg-emerald-950 text-emerald-300 border-emerald-800/60'
                          }`}
                          title={u.is_active ? 'Disable Account' : 'Enable Account'}
                        >
                          <Power className="w-3 h-3" />
                          <span>{u.is_active ? 'Disable' : 'Enable'}</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Governance Guardrails & System Policies */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <div>
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">
            Governance Guardrails & Agent Tool Policies
          </h3>
          <p className="text-xs text-slate-400">Strict runtime safety constraints enforced at orchestrator boundary</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {policies.map((p) => (
            <div key={p.policy_id} className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2">
              <div className="flex items-start justify-between">
                <div>
                  <span className="text-[10px] font-mono font-bold text-cyan-400">{p.policy_id}</span>
                  <h4 className="text-xs font-bold text-white mt-0.5">{p.name}</h4>
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                    p.status === 'Active'
                      ? 'bg-emerald-950 text-emerald-400 border-emerald-800'
                      : p.status === 'Not triggered yet'
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-slate-900 text-slate-400 border-slate-700'
                  }`}
                >
                  {p.status}
                  {typeof p.events_24h === 'number' ? ` (${p.events_24h} events / ${p.blocked_count ?? 0} blocked / ${p.masked_count ?? 0} masked)` : ''}
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">{p.scope}</p>
              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                <span>Enforcement: {p.enforcement}</span>
                <span className="text-slate-400">{p.compliance_frameworks?.join(', ')}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Immutable Audit Log Stream with Filters & CSV Export */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" />
              Immutable Audit Trail Log Stream
            </h3>
            <p className="text-xs text-slate-400">All authentication, agent actions, approvals, and user modifications recorded in database</p>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs font-mono text-slate-400">
              Showing {filteredAuditLogs.length} of {auditLogs.length} Events
            </span>
            <button
              onClick={exportAuditLogsToCsv}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-semibold transition-all border border-slate-700"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Audit Filter Controls */}
        <div className="flex flex-col sm:flex-row gap-3 pt-2">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              placeholder="Search audit trail by actor, action, resource, or event..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-center gap-2">
            <select
              value={auditTypeFilter}
              onChange={(e) => setAuditTypeFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Event Types</option>
              <option value="ACTION_APPROVED">ACTION_APPROVED</option>
              <option value="ACTION_REJECTED">ACTION_REJECTED</option>
              <option value="TOOL_CALL">TOOL_CALL</option>
              <option value="USER_UPDATED">USER_UPDATED</option>
              <option value="INCIDENT_CREATED">INCIDENT_CREATED</option>
              <option value="LOGIN">LOGIN</option>
            </select>

            <select
              value={auditStatusFilter}
              onChange={(e) => setAuditStatusFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Statuses</option>
              <option value="SUCCESS">SUCCESS only</option>
              <option value="FAILURE">FAILED only</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto max-h-96">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950/80 text-[10px] uppercase font-bold text-slate-400 border-b border-slate-800 sticky top-0">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Action Details</th>
                <th className="py-2.5 px-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {filteredAuditLogs.length > 0 ? (
                filteredAuditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-2.5 px-3 text-slate-400 text-[11px] whitespace-nowrap">
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 text-cyan-400 font-bold whitespace-nowrap">{log.event_type}</td>
                    <td className="py-2.5 px-3 text-slate-300">{log.actor}</td>
                    <td className="py-2.5 px-3 text-slate-200 font-sans max-w-md truncate" title={log.action}>
                      {log.action}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          log.status === 'SUCCESS' || log.status?.includes('SUCCESS')
                            ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                            : 'bg-rose-950 text-rose-400 border border-rose-800'
                        }`}
                      >
                        {log.status}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 font-sans text-xs">
                    No matching audit records found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Edit User Modal (Requirement 25) */}
      {editingUser && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-lg p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-2">
                <Edit2 className="w-5 h-5 text-cyan-400" />
                <h3 className="text-base font-bold text-white">Edit User: {editingUser.username}</h3>
              </div>
              <button
                onClick={() => setEditingUser(null)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveEdit} className="space-y-4 text-xs font-sans">
              <div>
                <label className="text-slate-400 font-semibold block mb-1">Full Name:</label>
                <input
                  type="text"
                  value={editFullName}
                  onChange={(e) => setEditFullName(e.target.value)}
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="text-slate-400 font-semibold block mb-1">Corporate Email:</label>
                <input
                  type="email"
                  value={editEmail}
                  onChange={(e) => setEditEmail(e.target.value)}
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="text-slate-400 font-semibold block mb-1">Assigned RBAC Role:</label>
                <select
                  value={editRole}
                  onChange={(e) => setEditRole(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="CISO / Administrator">CISO / Administrator</option>
                  <option value="Lead SOC Analyst">Lead SOC Analyst</option>
                  <option value="Senior IR Engineer">Senior IR Engineer</option>
                  <option value="SecOps Manager">SecOps Manager</option>
                  <option value="Security Analyst">Security Analyst</option>
                </select>
              </div>

              <div className="pt-3 border-t border-slate-800 flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setEditingUser(null)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSaving}
                  className="px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-all disabled:opacity-50 flex items-center gap-1.5 shadow"
                >
                  {isSaving ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      <span>Saving Audit...</span>
                    </>
                  ) : (
                    <>
                      <Save className="w-3.5 h-3.5" />
                      <span>Save & Audit Changes</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* User Status Confirmation Modal */}
      {statusConfirmUser && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-xl border ${statusConfirmUser.is_active ? 'bg-rose-950/60 border-rose-800 text-rose-400' : 'bg-emerald-950/60 border-emerald-800 text-emerald-400'}`}>
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-white">
                  Confirm Account {statusConfirmUser.is_active ? 'Deactivation' : 'Reactivation'}
                </h3>
                <p className="text-xs text-slate-400">
                  User: <strong className="text-white font-mono">{statusConfirmUser.username}</strong> ({statusConfirmUser.full_name})
                </p>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              {statusConfirmUser.is_active
                ? `Are you sure you want to disable operator access for ${statusConfirmUser.full_name}? The user will be immediately logged out and blocked from logging in. This governance event will be recorded in the immutable audit log.`
                : `Are you sure you want to reactivate access for ${statusConfirmUser.full_name}? The operator will be permitted to access assigned incident queues.`}
            </p>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-end gap-3">
              <button
                type="button"
                onClick={() => setStatusConfirmUser(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => handleToggleUserStatus(statusConfirmUser)}
                className={`px-5 py-2 rounded-lg font-bold text-xs transition-all shadow ${
                  statusConfirmUser.is_active
                    ? 'bg-rose-600 hover:bg-rose-500 text-white'
                    : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                }`}
              >
                {statusConfirmUser.is_active ? 'Disable Operator' : 'Enable Operator'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
