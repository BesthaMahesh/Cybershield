import React, { useState, useRef, useEffect, useCallback } from 'react';
import { useLocation, useNavigate, Link } from 'react-router-dom';
import {
  Bot,
  X,
  Send,
  Sparkles,
  ArrowRight,
  Maximize2,
  Terminal,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  RotateCw,
  ExternalLink,
  GripVertical,
} from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { chatApi } from '../../services/api';

interface Message {
  id?: string;
  sender: 'user' | 'assistant';
  text: string;
  suggestedActions?: Array<{ label: string; action: string; route?: string }>;
  toolsCalled?: Array<{ tool: string; params: any; result?: any }>;
  timestamp: string;
}

const QUICK_PROMPTS = [
  'Summarize open criticals',
  'Isolate FIN-SRV-07 now',
  'Explain MITRE T1078.004',
  'Draft CISO brief for latest incident',
  'Enrich C2 IP 198.51.100.42',
  'What does our playbook say about credential compromise?',
];

export const AIAssistantDrawer: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const match = location.pathname.match(/\/incidents\/(INC-[\w-]+)/i);
  const activeIncidentId = match ? match[1] : undefined;

  // Don't render the floating drawer if already on the full-page /assistant route
  const isFullPageRoute = location.pathname === '/assistant';

  const [isOpen, setIsOpen] = useState(false);
  const [drawerWidth, setDrawerWidth] = useState<number>(560);
  const [isResizing, setIsResizing] = useState(false);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [showToolTrace, setShowToolTrace] = useState<Record<number, boolean>>({});
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [llmStatus, setLlmStatus] = useState<{
    provider: string;
    model?: string;
    is_available: boolean;
    mode?: string;
    last_error_at?: string;
  } | null>(null);

  useEffect(() => {
    chatApi
      .getStatus()
      .then((data) => setLlmStatus(data))
      .catch(() => setLlmStatus({ provider: 'local', is_available: false, mode: 'heuristic' }));
  }, []);

  const [messages, setMessages] = useState<Message[]>([
    {
      sender: 'assistant',
      text: 'Greetings. I am the **CyberShield Autonomous AI Security Assistant** powered by LangGraph multi-agent orchestration. How can I assist your incident triage, forensic correlation, or playbook retrieval today?',
      suggestedActions: [
        { label: 'Summarize open criticals', action: 'summarize_criticals' },
        { label: 'Enrich C2 IP 198.51.100.42', action: 'enrich_ip' },
        { label: 'Playbook: credential compromise', action: 'check_playbook' },
      ],
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    },
  ]);

  const messagesEndRef = useRef<HTMLDivElement>(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    if (isOpen) {
      scrollToBottom();
    }
  }, [messages, isOpen]);

  // Drag-to-resize functionality (min 420px, max 50% viewport)
  const startResizing = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsResizing(true);
  }, []);

  const stopResizing = useCallback(() => {
    setIsResizing(false);
  }, []);

  const resize = useCallback(
    (e: MouseEvent) => {
      if (!isResizing) return;
      const minW = 420;
      const maxW = Math.max(minW, Math.floor(window.innerWidth * 0.5));
      const newW = window.innerWidth - e.clientX;
      if (newW >= minW && newW <= maxW) {
        setDrawerWidth(newW);
      }
    },
    [isResizing]
  );

  useEffect(() => {
    if (isResizing) {
      window.addEventListener('mousemove', resize);
      window.addEventListener('mouseup', stopResizing);
    }
    return () => {
      window.removeEventListener('mousemove', resize);
      window.removeEventListener('mouseup', stopResizing);
    };
  }, [isResizing, resize, stopResizing]);

  const toggleToolTrace = (idx: number) => {
    setShowToolTrace((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const copyToClipboard = (text: string, idx: number) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(idx);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const handleSend = async (textToSend?: string) => {
    const query = textToSend || input;
    if (!query.trim() || loading) return;

    const userMsg: Message = {
      sender: 'user',
      text: query,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const res = await chatApi.sendMessage(query, activeIncidentId);
      const assistantMsg: Message = {
        sender: 'assistant',
        text: res.reply || res.response || 'Action processed.',
        suggestedActions: res.suggested_actions,
        toolsCalled: res.tools_used || res.tool_calls || [],
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch (err: any) {
      setMessages((prev) => [
        ...prev,
        {
          sender: 'assistant',
          text: 'Unable to reach orchestrator gateway. Please verify that the CyberShield backend service is running on port 8000.',
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  if (isFullPageRoute) return null;

  return (
    <>
      {/* Floating Action Trigger Button */}
      {!isOpen && (
        <button
          onClick={() => setIsOpen(true)}
          className="fixed bottom-6 right-6 px-4 py-3 rounded-2xl bg-[#0d131f] border border-cyan-500/40 text-white font-semibold shadow-2xl shadow-cyan-950/80 transition-all hover:scale-105 hover:border-cyan-400 z-40 flex items-center gap-3 group cursor-pointer focus:outline-none focus:ring-2 focus:ring-cyan-500"
          aria-label="Ask SOC Assistant"
        >
          <div className="relative">
            <Bot className="w-5 h-5 text-cyan-400 group-hover:text-cyan-300" />
            <span className="w-2 h-2 rounded-full bg-emerald-400 absolute -top-0.5 -right-0.5 animate-pulse" />
          </div>
          <span className="text-sm font-bold text-white font-sans">Ask SOC Assistant</span>
        </button>
      )}

      {/* Backdrop Scrim */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/40 backdrop-blur-xs z-50 transition-opacity"
          onClick={() => setIsOpen(false)}
        />
      )}

      {/* Full-Height Resizable Drawer */}
      {isOpen && (
        <div
          style={{ width: `${drawerWidth}px` }}
          className="fixed top-0 bottom-0 right-0 bg-[#090d16] border-l border-[#1a2333] shadow-2xl z-50 flex flex-col overflow-hidden animate-in fade-in slide-in-from-right-4 duration-200"
        >
          {/* Drag Resize Handle on Left Edge */}
          <div
            onMouseDown={startResizing}
            className={`absolute top-0 bottom-0 left-0 w-2 cursor-ew-resize hover:bg-cyan-500/40 transition-colors z-50 flex items-center justify-center ${
              isResizing ? 'bg-cyan-500/60' : ''
            }`}
            title="Drag to resize drawer width"
          >
            <div className="w-0.5 h-8 bg-slate-600/60 rounded-full" />
          </div>

          {/* Header */}
          <div className="p-4 bg-[#0d131f] border-b border-[#172133] flex items-center justify-between pl-5">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-xl bg-cyan-950/80 border border-cyan-700/50 flex items-center justify-center text-cyan-300 shadow">
                <Bot className="w-5 h-5" />
              </div>
              <div>
                <h4 className="text-sm font-bold text-white flex items-center gap-1.5">
                  <span>CyberShield SOC Assistant</span>
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                </h4>
                <div className="flex items-center gap-1.5 flex-wrap mt-0.5">
                  {llmStatus?.mode === 'live' && llmStatus?.is_available ? (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-950/70 text-cyan-300 border border-cyan-800/60 font-semibold flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                      LLM: {llmStatus?.provider?.toUpperCase() || 'ONLINE'}
                    </span>
                  ) : llmStatus?.mode === 'Degraded - fallback mode' ? (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-rose-950/70 text-rose-300 border border-rose-800/60 font-semibold flex items-center gap-1" title={llmStatus?.last_error_at || ''}>
                      <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                      Degraded - fallback mode {llmStatus?.last_error_at ? `(${new Date(llmStatus.last_error_at).toLocaleTimeString()})` : ''}
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-amber-950/70 text-amber-300 border border-amber-800/60 font-semibold flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                      Local mode (no LLM key)
                    </span>
                  )}
                  {activeIncidentId && (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                      Context: {activeIncidentId}
                    </span>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              <Link
                to="/assistant"
                onClick={() => setIsOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#162032] transition-colors flex items-center gap-1 text-xs font-mono"
                title="Open Full Page Assistant (/assistant)"
              >
                <ExternalLink className="w-4 h-4 text-cyan-400" />
                <span className="hidden sm:inline">Full Page</span>
              </Link>
              <button
                onClick={() => setIsOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#162032] transition-colors cursor-pointer"
                aria-label="Close Assistant Drawer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
          </div>

          {/* Messages Body */}
          <div className="flex-1 overflow-y-auto p-4 space-y-4 text-sm">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`flex flex-col ${m.sender === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div
                  className={`max-w-[92%] rounded-2xl p-4 text-sm leading-relaxed ${
                    m.sender === 'user'
                      ? 'bg-cyan-600 text-white font-medium rounded-tr-none shadow-md [overflow-wrap:anywhere]'
                      : 'bg-[#0d131f] border border-[#1a2333] text-slate-200 rounded-tl-none font-sans shadow-sm [overflow-wrap:anywhere]'
                  }`}
                >
                  {m.sender === 'assistant' ? (
                    <div className="prose prose-invert max-w-none text-sm leading-relaxed space-y-2">
                      <ReactMarkdown
                        remarkPlugins={[remarkGfm]}
                        components={{
                          pre({ children }) {
                            return (
                              <div className="relative group my-2">
                                <pre className="p-3 rounded-lg bg-[#05080f] border border-[#172133] text-xs font-mono text-cyan-300 overflow-x-auto">
                                  {children}
                                </pre>
                              </div>
                            );
                          },
                          code({ className, children, ...props }) {
                            return (
                              <code className="px-1.5 py-0.5 rounded bg-[#0a0f1b] border border-[#1f293d] font-mono text-xs text-cyan-300" {...props}>
                                {children}
                              </code>
                            );
                          },
                        }}
                      >
                        {m.text}
                      </ReactMarkdown>
                    </div>
                  ) : (
                    <span>{m.text}</span>
                  )}

                  {/* Copy message button */}
                  <div className="flex justify-end mt-1.5 pt-1 border-t border-slate-800/40">
                    <button
                      onClick={() => copyToClipboard(m.text, idx)}
                      className="text-[10px] text-slate-400 hover:text-slate-200 font-mono flex items-center gap-1 transition-colors"
                      title="Copy text"
                    >
                      {copiedIndex === idx ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" />
                          <span className="text-emerald-400">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Tool calls chip */}
                {m.toolsCalled && m.toolsCalled.length > 0 && (
                  <div className="mt-1.5 max-w-[92%]">
                    <button
                      onClick={() => toggleToolTrace(idx)}
                      className="px-2.5 py-1 rounded-md bg-[#111927] border border-[#1d273a] text-xs text-cyan-400 font-mono flex items-center gap-1.5 hover:bg-[#152033]"
                    >
                      <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                      <span>
                        Used {m.toolsCalled.length} tool(s):{' '}
                        {m.toolsCalled.map((t) => t.tool).join(', ')}
                      </span>
                      {showToolTrace[idx] ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </button>

                    {showToolTrace[idx] && (
                      <div className="mt-1 p-2.5 rounded-lg bg-[#070b13] border border-[#172133] text-xs font-mono text-slate-400 space-y-1.5 overflow-x-auto max-h-48 overflow-y-auto">
                        {m.toolsCalled.map((tc, tIdx) => (
                          <div key={tIdx} className="border-b border-slate-800/60 pb-1.5">
                            <span className="text-cyan-300 font-bold">{tc.tool}</span>
                            <span className="text-slate-500">
                              ({JSON.stringify(tc.params || (tc as any).input)})
                            </span>
                            {(tc as any).output_summary && (
                              <div className="text-[11px] text-slate-300 mt-0.5">
                                → {(tc as any).output_summary}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Suggested Action Buttons */}
                {m.suggestedActions && m.suggestedActions.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2 max-w-[92%]">
                    {m.suggestedActions.map((btn, bIdx) => (
                      <button
                        key={bIdx}
                        onClick={() => {
                          if (btn.route) navigate(btn.route);
                          else handleSend(btn.label);
                        }}
                        className="px-2.5 py-1 rounded-lg bg-[#0e1626] hover:bg-cyan-950 hover:text-cyan-300 border border-[#1a2538] text-xs font-mono text-slate-400 transition-colors flex items-center gap-1 cursor-pointer"
                      >
                        <span>{btn.label}</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    ))}
                  </div>
                )}

                <span className="text-[10px] text-slate-500 font-mono mt-1 px-1">
                  {m.timestamp}
                </span>
              </div>
            ))}

            {loading && (
              <div className="flex items-center gap-2 text-slate-400 text-xs font-mono p-3 bg-[#0d131f] rounded-xl border border-[#1a2333] w-fit">
                <Sparkles className="w-4 h-4 text-cyan-400 animate-spin" />
                <span>Invoking LangGraph multi-agent tools...</span>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {/* Quick Prompts Bar (Wraps onto multiple lines per Requirement 12) */}
          <div className="p-3 bg-[#0a0f1b] border-t border-[#141b2b] flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
            {QUICK_PROMPTS.map((prompt, pIdx) => (
              <button
                key={pIdx}
                onClick={() => handleSend(prompt)}
                className="px-2.5 py-1 rounded-full bg-[#111927] hover:bg-[#1a253a] hover:text-white border border-[#1d273a] text-xs text-slate-400 transition-colors cursor-pointer"
              >
                {prompt}
              </button>
            ))}
          </div>

          {/* Input Box Fixed at Bottom */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }}
            className="p-3.5 bg-[#0d131f] border-t border-[#172133] flex items-center gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask assistant (e.g. 'Enrich C2 IP 198.51.100.42' or 'Summarize latest investigation')..."
              className="flex-1 bg-[#090d16] border border-[#1a2333] rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              className="p-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white transition-all disabled:opacity-40 cursor-pointer focus:outline-none focus:ring-2 focus:ring-cyan-400"
              aria-label="Send query"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      )}
    </>
  );
};