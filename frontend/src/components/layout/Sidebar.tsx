import React, { useState, useEffect } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  ShieldCheck,
  ChevronUp,
  LogOut,
  UserCheck,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { UserRole } from '../../types';
import { incidentsApi } from '../../services/api';

interface NavItem {
  name: string;
  path: string;
  badge?: string | number;
}

const navItems: NavItem[] = [
  { name: 'Command Center', path: '/' },
  { name: 'Incidents', path: '/incidents' },
  { name: 'Alerts & Detections', path: '/threats' },
  { name: 'Investigation Workbench', path: '/workbench' },
  { name: 'Playbooks & Response', path: '/playbooks' },
  { name: 'Approvals', path: '/approvals' },
  { name: 'Threat Intelligence', path: '/intelligence' },
  { name: 'Knowledge Base', path: '/knowledge' },
  { name: 'AI SOC Assistant', path: '/assistant' },
  { name: 'Agent Observability', path: '/observability' },
  { name: 'Reports & Compliance', path: '/reports' },
  { name: 'Integrations', path: '/integrations' },
  { name: 'Admin & Governance', path: '/admin' },
];

export const Sidebar: React.FC = () => {
  const { user, logout, quickLogin } = useAuth();
  const navigate = useNavigate();
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState<number>(0);

  useEffect(() => {
    const fetchPendingCount = () => {
      incidentsApi
        .getPendingActions()
        .then((acts: any[]) => {
          if (Array.isArray(acts)) {
            setPendingApprovalsCount(acts.length);
          }
        })
        .catch(() => {});
    };

    fetchPendingCount();
    const interval = setInterval(fetchPendingCount, 4000);
    return () => clearInterval(interval);
  }, []);

  const roles: Array<{ role: UserRole; label: string; desc: string }> = [
    { role: 'incident_responder', label: 'David Miller', desc: 'Senior IR Engineer · RBAC' },
    { role: 'soc_analyst', label: 'Sarah Connor', desc: 'Lead SOC Analyst · RBAC' },
    { role: 'security_manager', label: 'Elena Rostova', desc: 'SecOps Manager · RBAC' },
    { role: 'ciso_admin', label: 'Alex Vance', desc: 'CISO / Admin · Enterprise Authority' },
  ];

  return (
    <aside className="w-56 bg-[#090d16] border-r border-[#141a29] flex flex-col shrink-0 select-none z-30">
      {/* Brand logo & platform title matching exact image */}
      <div className="h-16 flex items-center px-5 gap-2.5">
        <div className="w-6 h-6 flex items-center justify-center text-[#22d3ee]">
          <ShieldCheck className="w-6 h-6 stroke-[2.2]" />
        </div>
        <span className="font-semibold text-[15px] tracking-tight text-white font-sans">
          CyberShield
        </span>
      </div>

      {/* Navigation links matching exact image list */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-2 space-y-0.5">
        {navItems.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            end={item.path === '/'}
            className={({ isActive }) =>
              `flex items-center justify-between px-3 py-2 rounded-lg text-xs font-normal transition-all ${
                isActive
                  ? 'bg-[#141c2c] text-white font-medium shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-[#0f1523]'
              }`
            }
          >
            <span className="truncate">{item.name}</span>
            {item.path === '/approvals' ? (
              pendingApprovalsCount > 0 ? (
                <span className="text-[10px] px-1.5 py-0.2 rounded-full font-bold bg-[#d97706] text-white shadow-sm font-mono">
                  {pendingApprovalsCount}
                </span>
              ) : null
            ) : item.badge !== undefined ? (
              <span className="text-[10px] px-1.5 py-0.2 rounded-full font-bold bg-[#d97706] text-white shadow-sm font-mono">
                {item.badge}
              </span>
            ) : null}
          </NavLink>
        ))}
      </nav>

      {/* Bottom User Card matching exact image: Priya Sharma / Incident Responder · RBAC */}
      <div className="p-3 border-t border-[#141a29] relative">
        <div
          onClick={() => setUserMenuOpen(!userMenuOpen)}
          className="p-2 rounded-lg hover:bg-[#141c2c] transition-colors cursor-pointer flex items-center justify-between"
        >
          <div>
            <div
              className="text-xs font-semibold text-white truncate max-w-[140px]"
              title={
                user?.full_name ||
                (user?.role === 'ciso_admin'
                  ? 'Alex Vance'
                  : user?.role === 'soc_analyst'
                  ? 'Sarah Connor'
                  : user?.role === 'security_manager'
                  ? 'Elena Rostova'
                  : 'David Miller')
              }
            >
              {user?.full_name ||
                (user?.role === 'ciso_admin'
                  ? 'Alex Vance'
                  : user?.role === 'soc_analyst'
                  ? 'Sarah Connor'
                  : user?.role === 'security_manager'
                  ? 'Elena Rostova'
                  : 'David Miller')}
            </div>
            <div className="text-[10px] text-slate-300 font-sans mt-0.5 truncate max-w-[140px]">
              {user?.role === 'ciso_admin' || (user?.role as string) === 'admin'
                ? 'CISO / Admin · RBAC'
                : user?.role === 'soc_analyst'
                ? 'Lead SOC Analyst · RBAC'
                : user?.role === 'security_manager'
                ? 'SecOps Manager · RBAC'
                : 'Incident Responder · RBAC'}
            </div>
          </div>
          <ChevronUp className={`w-3.5 h-3.5 text-slate-500 transition-transform ${userMenuOpen ? 'rotate-180' : ''}`} />
        </div>

        {/* User Role Switcher & Logout Popover */}
        {userMenuOpen && (
          <div className="absolute bottom-16 left-3 right-3 bg-[#0f172a] border border-[#1e293b] rounded-xl shadow-2xl p-2 z-50 space-y-1 text-xs animate-in fade-in zoom-in-95 duration-100">
            <div className="px-2 py-1 text-[10px] font-bold uppercase text-slate-500 tracking-wider">
              Switch Persona
            </div>
            {roles.map((r) => (
              <button
                key={r.role}
                onClick={() => {
                  quickLogin(r.role);
                  setUserMenuOpen(false);
                }}
                className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs transition-colors flex flex-col ${
                  user?.role === r.role
                    ? 'bg-[#2563eb] text-white font-medium'
                    : 'text-slate-300 hover:bg-[#1e293b]'
                }`}
              >
                <span>{r.label}</span>
                <span className="text-[10px] opacity-75">{r.desc}</span>
              </button>
            ))}
            <div className="pt-1 border-t border-[#1e293b] mt-1">
              <button
                onClick={() => {
                  logout();
                  navigate('/login');
                }}
                className="w-full text-left px-2.5 py-1.5 rounded-lg text-rose-400 hover:bg-rose-950/40 text-xs flex items-center gap-2"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
