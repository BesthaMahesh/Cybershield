import React, { useState, useRef, useEffect } from 'react';
import {
  Bot,
  Send,
  Sparkles,
  Terminal,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  ArrowRight,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { PageHeader } from '../../components/common/PageHeader';
import { chatApi } from '../../services/api';

interface Message {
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
  'Draft CISO brief for latest investigation',
  'Enrich C2 IP 198.51.100.42',
  'What does our playbook say about credential compromise?',
];

export const AIAssistantPage: React.FC = () => {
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
      text: 'Greetings. I am the **CyberShield Autonomous AI Security Assistant** in Full-Page Workspace mode. I have direct access to your SOC data plane, LangGraph multi-agent pipeline, threat intelligence repositories, and verified playbooks.',
      suggestedActions: [
        { label: 'Summarize open criticals', action: 'summarize_criticals' },
        { label: 'Enrich C2 IP 198.51.100.42', action: 'enrich_ip' },
        { label: 'Summarize latest investigation', action: 'latest_inv' },
      ],
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    },
  ]);

  const messagesEndRef = useRef<HTMLDivElement>(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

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
      const res = await chatApi.sendMessage(query);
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

  return (
    <div className="space-y-4 max-w-5xl mx-auto h-[calc(100vh-5.5rem)] flex flex-col">
      <PageHeader
        icon={Bot}
        title="AI SOC Copilot & Autonomous Assistant"
        subtitle="Conversational investigation workspace with exact entity extraction, grounded RAG citations, and guardrailed containment."
        badge={
          llmStatus?.mode === 'live' && llmStatus?.is_available
            ? `LLM: ${llmStatus?.provider?.toUpperCase() || 'ONLINE'}`
            : llmStatus?.mode === 'Degraded - fallback mode'
            ? `Degraded - fallback mode${llmStatus?.last_error_at ? ` (${new Date(llmStatus.last_error_at).toLocaleTimeString()})` : ''}`
            : 'Local mode (no LLM key)'
        }
      />

      {/* Main Chat Container */}
      <div className="flex-1 bg-[#090d16] border border-[#1a2333] rounded-2xl flex flex-col overflow-hidden shadow-xl">
        {/* Messages Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 text-sm">
          {messages.map((m, idx) => (
            <div
              key={idx}
              className={`flex flex-col ${m.sender === 'user' ? 'items-end' : 'items-start'}`}
            >
              <div
                className={`max-w-[85%] rounded-2xl p-4 text-sm leading-relaxed ${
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
                            <pre className="p-3 rounded-lg bg-[#05080f] border border-[#172133] text-xs font-mono text-cyan-300 overflow-x-auto my-2">
                              {children}
                            </pre>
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

                <div className="flex justify-end mt-2 pt-1 border-t border-slate-800/40">
                  <button
                    onClick={() => copyToClipboard(m.text, idx)}
                    className="text-[10px] text-slate-400 hover:text-slate-200 font-mono flex items-center gap-1 transition-colors"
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

              {/* Tool Calls */}
              {m.toolsCalled && m.toolsCalled.length > 0 && (
                <div className="mt-2 max-w-[85%]">
                  <button
                    onClick={() => toggleToolTrace(idx)}
                    className="px-3 py-1 rounded-md bg-[#111927] border border-[#1d273a] text-xs text-cyan-400 font-mono flex items-center gap-1.5 hover:bg-[#152033]"
                  >
                    <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                    <span>
                      Executed {m.toolsCalled.length} tool(s):{' '}
                      {m.toolsCalled.map((t) => t.tool).join(', ')}
                    </span>
                    {showToolTrace[idx] ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  </button>

                  {showToolTrace[idx] && (
                    <div className="mt-1 p-3 rounded-lg bg-[#070b13] border border-[#172133] text-xs font-mono text-slate-400 space-y-1.5 overflow-x-auto">
                      {m.toolsCalled.map((tc, tIdx) => (
                        <div key={tIdx} className="border-b border-slate-800/60 pb-1.5">
                          <span className="text-cyan-300 font-bold">{tc.tool}</span>
                          <span className="text-slate-500">({JSON.stringify(tc.params || (tc as any).input)})</span>
                          {(tc as any).output_summary && (
                            <div className="text-[11px] text-slate-300 mt-0.5">→ {(tc as any).output_summary}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Suggested Actions */}
              {m.suggestedActions && m.suggestedActions.length > 0 && (
                <div className="flex flex-wrap gap-2 mt-2 max-w-[85%]">
                  {m.suggestedActions.map((btn, bIdx) => (
                    <button
                      key={bIdx}
                      onClick={() => handleSend(btn.label)}
                      className="px-3 py-1 rounded-lg bg-[#0e1626] hover:bg-cyan-950 hover:text-cyan-300 border border-[#1a2538] text-xs font-mono text-slate-400 transition-colors flex items-center gap-1"
                    >
                      <span>{btn.label}</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  ))}
                </div>
              )}

              <span className="text-[10px] text-slate-500 font-mono mt-1 px-1">{m.timestamp}</span>
            </div>
          ))}

          {loading && (
            <div className="flex items-center gap-2 text-slate-400 text-xs font-mono p-3 bg-[#0d131f] rounded-xl border border-[#1a2333] w-fit">
              <Sparkles className="w-4 h-4 text-cyan-400 animate-spin" />
              <span>Invoking LangGraph multi-agent tools & LLM inference...</span>
            </div>
          )}
          <div ref={messagesEndRef} />
        </div>

        {/* Quick Prompts Bar */}
        <div className="p-3.5 bg-[#0a0f1b] border-t border-[#141b2b] flex flex-wrap gap-2">
          {QUICK_PROMPTS.map((prompt, pIdx) => (
            <button
              key={pIdx}
              onClick={() => handleSend(prompt)}
              className="px-3 py-1 rounded-full bg-[#111927] hover:bg-[#1a253a] hover:text-white border border-[#1d273a] text-xs text-slate-400 transition-colors cursor-pointer"
            >
              {prompt}
            </button>
          ))}
        </div>

        {/* Input Composer Fixed at Bottom */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="p-4 bg-[#0d131f] border-t border-[#172133] flex items-center gap-3"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Type question or instruction (e.g. 'Isolate FIN-SRV-07', 'Enrich C2 IP 198.51.100.42', 'Summarize latest investigation')..."
            className="flex-1 bg-[#090d16] border border-[#1a2333] rounded-xl px-4 py-3 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="px-5 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm transition-all disabled:opacity-40 cursor-pointer flex items-center gap-2"
          >
            <span>Send</span>
            <Send className="w-4 h-4" />
          </button>
        </form>
      </div>
    </div>
  );
};
export default AIAssistantPage;
