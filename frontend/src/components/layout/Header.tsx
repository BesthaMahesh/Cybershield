import React, { useState, useEffect, useRef } from 'react';
import {
  Search,
  Bell,
  BookOpen,
  ChevronDown,
  LogOut,
  ShieldAlert,
  Sparkles,
  Command,
  X,
  ArrowRight,
  ExternalLink,
  CheckCircle2,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import { UserRole } from '../../types';

export const Header: React.FC = () => {
  const { user, logout, quickLogin } = useAuth();
  const navigate = useNavigate();
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [searchModalOpen, setSearchModalOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Global Ctrl + K listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        setSearchModalOpen(true);
      } else if (e.key === 'Escape') {
        setSearchModalOpen(false);
        setNotificationsOpen(false);
        setDropdownOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const roles: Array<{ role: UserRole; label: string; desc: string }> = [
    { role: 'soc_analyst', label: 'SOC Analyst', desc: 'Alert triage & initial detection' },
    { role: 'incident_responder', label: 'Incident Responder', desc: 'Containment approval & response' },
    { role: 'security_manager', label: 'Security Manager', desc: 'Compliance & SLA oversight' },
    { role: 'ciso_admin', label: 'CISO / Admin', desc: 'Full enterprise authority & policy' },
  ];

  const notifications = [
    { id: 1, title: 'Suspicious outbound data transfer', asset: '10.21.4.8 -> External', time: '2m ago', severity: 'Critical' },
    { id: 2, title: 'Possible credential brute force', asset: 'Finance Team', time: '6m ago', severity: 'High' },
    { id: 3, title: 'Phishing email detected', asset: '192.168.1.24', time: '11m ago', severity: 'High' },
    { id: 4, title: 'Malware signature match', asset: 'HR-LAP-07', time: '18m ago', severity: 'Medium' },
    { id: 5, title: 'Unusual login location', asset: 'User: john.d', time: '24m ago', severity: 'Medium' },
  ];

  const quickLinks = [
    { label: 'Threat Telemetry Stream', path: '/threats', category: 'Detection' },
    { label: 'Active Incidents & IR Workbench', path: '/incidents', category: 'Investigations' },
    { label: 'LangGraph 6-Agent State Engine', path: '/agents', category: 'Orchestration' },
    { label: 'IOC Enrichment Engine (IP / Domain / Hash)', path: '/intelligence', category: 'Threat Intel' },
    { label: 'Context Freshness RAG Knowledge Base', path: '/knowledge', category: 'Knowledge' },
    { label: 'Audit-Ready Compliance Dossiers', path: '/reports', category: 'Compliance' },
  ];

  const filteredLinks = quickLinks.filter(
    (l) => l.label.toLowerCase().includes(searchQuery.toLowerCase()) || l.category.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <>
      <header className="h-16 bg-[#0a0e1a]/90 backdrop-blur border-b border-[#151c2e] px-6 flex items-center justify-between shrink-0 z-20">
        {/* Global Search Bar with Ctrl + K badge */}
        <div className="flex items-center gap-4 w-full max-w-md">
          <div
            onClick={() => setSearchModalOpen(true)}
            className="relative w-full cursor-pointer group"
          >
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 group-hover:text-cyan-400 transition-colors" />
            <input
              type="text"
              readOnly
              value=""
              placeholder="Search incidents, alerts, assets, policies..."
              className="w-full bg-[#111726] border border-[#1a233a] hover:border-[#2d3a5e] rounded-xl pl-10 pr-20 py-2 text-xs text-slate-200 placeholder-slate-400 cursor-pointer focus:outline-none transition-all font-sans"
            />
            <div className="absolute right-2.5 top-1/2 -translate-y-1/2 flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#1a233a] border border-slate-700 text-[10px] text-slate-400 font-mono">
              <span>Ctrl + K</span>
            </div>
          </div>
        </div>

        {/* Right Section Controls */}
        <div className="flex items-center gap-4">
          {/* Notifications Bell with badge 12 */}
          <div className="relative">
            <button
              onClick={() => {
                setNotificationsOpen(!notificationsOpen);
                setDropdownOpen(false);
              }}
              className="relative p-2.5 rounded-xl bg-[#111726] border border-[#1a233a] hover:border-slate-700 text-slate-300 hover:text-white transition-all cursor-pointer"
            >
              <Bell className="w-4 h-4" />
              <span className="absolute -top-1 -right-1 w-5 h-5 rounded-full bg-rose-600 text-white text-[10px] font-bold flex items-center justify-center shadow-md shadow-rose-950">
                12
              </span>
            </button>

            {/* Notifications Dropdown */}
            {notificationsOpen && (
              <div className="absolute right-0 mt-2 w-80 bg-[#111726] border border-[#1a233a] rounded-2xl shadow-2xl p-4 z-50 space-y-3">
                <div className="flex items-center justify-between border-b border-[#1a233a] pb-2.5">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-rose-400" />
                    <span className="text-xs font-bold text-white uppercase tracking-wider">Priority Notifications</span>
                  </div>
                  <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40">
                    12 Total
                  </span>
                </div>

                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {notifications.map((n) => (
                    <div
                      key={n.id}
                      onClick={() => {
                        navigate('/incidents');
                        setNotificationsOpen(false);
                      }}
                      className="p-2.5 rounded-xl bg-[#0a0e1a] border border-[#1a233a] hover:border-cyan-700/60 transition-colors cursor-pointer text-xs space-y-1"
                    >
                      <div className="flex items-center justify-between">
                        <span
                          className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${
                            n.severity === 'Critical'
                              ? 'bg-rose-950 text-rose-300 border border-rose-800'
                              : 'bg-amber-950 text-amber-300 border border-amber-800'
                          }`}
                        >
                          {n.severity}
                        </span>
                        <span className="text-[10px] font-mono text-slate-500">{n.time}</span>
                      </div>
                      <p className="text-slate-200 font-medium text-xs truncate">{n.title}</p>
                      <p className="text-[10px] font-mono text-slate-400 truncate">{n.asset}</p>
                    </div>
                  ))}
                </div>

                <button
                  onClick={() => {
                    navigate('/threats');
                    setNotificationsOpen(false);
                  }}
                  className="w-full py-1.5 text-center text-xs text-cyan-400 hover:text-cyan-300 font-semibold block pt-2 border-t border-[#1a233a]"
                >
                  View All Telemetry Alerts →
                </button>
              </div>
            )}
          </div>

          {/* Book / Documentation Button */}
          <button
            onClick={() => navigate('/knowledge')}
            title="Knowledge & Documentation"
            className="p-2.5 rounded-xl bg-[#111726] border border-[#1a233a] hover:border-slate-700 text-slate-300 hover:text-white transition-all cursor-pointer"
          >
            <BookOpen className="w-4 h-4" />
          </button>

          {/* User Profile Pill matching image: MM Avatar, Mahesh B., SOC Analyst */}
          <div className="relative">
            <button
              onClick={() => {
                setDropdownOpen(!dropdownOpen);
                setNotificationsOpen(false);
              }}
              className="flex items-center gap-3 px-3 py-1.5 rounded-xl bg-[#111726] border border-[#1a233a] hover:border-slate-700 transition-all cursor-pointer"
            >
              <div className="w-8 h-8 rounded-full bg-[#7c3aed] flex items-center justify-center text-white font-bold text-xs shadow-md shadow-purple-950">
                MM
              </div>
              <div className="text-left hidden sm:block">
                <p className="text-xs font-bold text-white leading-tight">Mahesh B.</p>
                <p className="text-[10px] text-slate-400 font-sans leading-tight">
                  {user?.role ? user.role.replace('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase()) : 'SOC Analyst'}
                </p>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400 ml-1" />
            </button>

            {/* RBAC Role Switcher Dropdown */}
            {dropdownOpen && (
              <div className="absolute right-0 mt-2 w-64 bg-[#111726] border border-[#1a233a] rounded-2xl shadow-2xl py-2 z-50">
                <div className="px-4 py-3 border-b border-[#1a233a]">
                  <p className="text-xs font-bold text-white">Mahesh B.</p>
                  <p className="text-[11px] text-slate-400 font-mono">mahesh@cybershield.corp</p>
                </div>

                <div className="px-3 py-2">
                  <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500 mb-2">
                    Switch Active RBAC Role
                  </p>
                  {roles.map((r) => (
                    <button
                      key={r.role}
                      onClick={() => {
                        quickLogin(r.role);
                        setDropdownOpen(false);
                      }}
                      className={`w-full text-left px-3 py-2 rounded-xl text-xs transition-all mb-1 flex flex-col ${
                        user?.role === r.role
                          ? 'bg-[#5542f6] text-white font-bold shadow-md shadow-[#5542f6]/40'
                          : 'text-slate-300 hover:bg-[#1a233a]'
                      }`}
                    >
                      <span>{r.label}</span>
                      <span className="text-[10px] opacity-75 font-normal">{r.desc}</span>
                    </button>
                  ))}
                </div>

                <div className="px-3 pt-2 border-t border-[#1a233a]">
                  <button
                    onClick={() => {
                      logout();
                      navigate('/login');
                    }}
                    className="w-full text-left px-3 py-2 rounded-xl text-xs text-rose-400 hover:bg-rose-950/40 flex items-center gap-2 transition-colors font-medium"
                  >
                    <LogOut className="w-4 h-4" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Global Command / Search Palette Modal (Ctrl + K) */}
      {searchModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-md z-50 flex items-start justify-center pt-24 p-4">
          <div className="bg-[#111726] border border-[#1a233a] rounded-2xl w-full max-w-xl shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-150">
            <div className="p-4 border-b border-[#1a233a] flex items-center gap-3">
              <Search className="w-5 h-5 text-cyan-400" />
              <input
                ref={searchInputRef}
                autoFocus
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search modules, IOCs, incidents, playbooks..."
                className="w-full bg-transparent text-sm text-white placeholder-slate-500 focus:outline-none font-sans"
              />
              <button
                onClick={() => setSearchModalOpen(false)}
                className="p-1 rounded-lg hover:bg-slate-800 text-slate-400"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-3 max-h-80 overflow-y-auto space-y-1">
              <div className="text-[10px] font-bold text-slate-500 uppercase px-2 py-1">Quick Navigation</div>
              {filteredLinks.map((item, idx) => (
                <div
                  key={idx}
                  onClick={() => {
                    navigate(item.path);
                    setSearchModalOpen(false);
                  }}
                  className="px-3 py-2.5 rounded-xl hover:bg-[#1a233a] text-xs flex items-center justify-between cursor-pointer text-slate-200 transition-colors"
                >
                  <div className="flex items-center gap-2.5">
                    <ArrowRight className="w-3.5 h-3.5 text-cyan-400" />
                    <span className="font-medium text-white">{item.label}</span>
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 bg-[#0a0e1a] px-2 py-0.5 rounded border border-slate-800">
                    {item.category}
                  </span>
                </div>
              ))}
            </div>

            <div className="p-3 bg-[#0a0e1a] border-t border-[#1a233a] flex items-center justify-between text-[11px] font-mono text-slate-500">
              <span>Press ESC to close</span>
              <span>CyberShield Search v1.0</span>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
