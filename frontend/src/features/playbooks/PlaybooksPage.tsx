import React, { useState, useEffect } from 'react';
import {
  BookOpen,
  Upload,
  Calendar,
  AlertTriangle,
  CheckCircle2,
  FileText,
  Search,
  Eye,
  X,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import { knowledgeApi } from '../../services/api';
import { KnowledgeDocument } from '../../types';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';
import { useAuth } from '../../context/AuthContext';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { formatRelativeTime } from '../../utils/formatters';

export const PlaybooksPage: React.FC = () => {
  const { toast } = useToast();
  const { user } = useAuth();
  const canManagePlaybooks = ['security_manager', 'ciso_admin', 'admin'].includes((user?.role || '').toLowerCase());
  const [documents, setDocuments] = useState<KnowledgeDocument[]>([]);
  const [selectedDoc, setSelectedDoc] = useState<KnowledgeDocument | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [title, setTitle] = useState('');
  const [docType, setDocType] = useState('playbook');
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(false);

  const fetchDocs = async (isManual = false) => {
    try {
      setLoading(true);
      const res = await knowledgeApi.listDocuments();
      setDocuments(res || []);
      if (isManual) {
        toast('Playbooks and policies refreshed', 'success');
      }
    } catch (err) {
      console.error('Failed to load documents:', err);
      toast('Failed to load playbooks repository', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDocs();
  }, []);

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title || !content) {
      toast('Please provide both title and content', 'warning');
      return;
    }

    try {
      await knowledgeApi.uploadDocument({
        title,
        document_type: docType,
        document_version: '1.0.0',
        content,
        metadata: {
          classification: 'Internal Confidential',
          effective_days: 365,
        },
      });

      toast(`Playbook "${title}" ingested and indexed successfully!`, 'success');
      setIsUploading(false);
      setTitle('');
      setContent('');
      await fetchDocs();
    } catch (err: any) {
      console.error('Failed to ingest playbook:', err);
      toast(err.response?.data?.detail || 'Failed to ingest playbook', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={BookOpen}
        title="Security Policies & Incident Response Playbooks"
        subtitle="Enterprise playbooks with version tracking, approval lifecycles, and context freshness validation."
        badge={`${documents.length} Playbooks`}
        actions={
          <div className="flex items-center gap-2">
            <button
              onClick={() => fetchDocs(true)}
              disabled={loading}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            {canManagePlaybooks && (
              <button
                onClick={() => setIsUploading(true)}
                className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs shadow-md shadow-cyan-950 transition-all"
              >
                <Upload className="w-4 h-4" />
                <span>Ingest New Playbook</span>
              </button>
            )}
          </div>
        }
      />

      {/* Catalog Cards Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[1, 2, 3].map((i) => (
            <div key={i} className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 space-y-4 animate-pulse">
              <div className="h-4 bg-slate-800 rounded w-1/3"></div>
              <div className="h-16 bg-slate-800/60 rounded"></div>
              <div className="h-6 bg-slate-800/40 rounded"></div>
            </div>
          ))}
        </div>
      ) : documents.length > 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {documents.map((doc) => (
            <div
              key={doc.id}
              className={`bg-slate-900/80 border rounded-2xl p-5 shadow-lg flex flex-col justify-between transition-all ${
                doc.is_stale ? 'border-amber-900/50 hover:border-amber-700/80' : 'border-slate-800/80 hover:border-slate-700'
              }`}
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="text-[10px] font-mono font-bold text-cyan-400">{doc.document_id}</span>
                    <h3 className="text-sm font-bold text-white mt-1 leading-snug">{doc.title}</h3>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                      doc.is_stale
                        ? 'bg-amber-950 text-amber-300 border border-amber-800'
                        : 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                    }`}
                  >
                    v{doc.document_version}
                  </span>
                </div>

                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800/80 text-xs text-slate-300 font-sans line-clamp-3 leading-relaxed">
                  {doc.content_summary || doc.title}
                </div>

                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-slate-400">Steps / Scope:</span>
                  <span className="font-bold text-cyan-300 font-sans">
                    {(doc.metadata as any)?.steps_count || 4} steps · {(doc.metadata as any)?.owner || 'SecOps IR'}
                  </span>
                </div>

                <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800/60">
                  <span>Type: {doc.document_type}</span>
                  <span className="text-emerald-400 font-semibold">
                    {formatRelativeTime(doc.created_at || (doc as any).updated_at || '2026-11-20T00:00:00Z')}
                  </span>
                </div>
              </div>

              <div className="pt-4 flex items-center justify-end">
                <button
                  onClick={() => setSelectedDoc(doc)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Eye className="w-3.5 h-3.5" />
                  <span>Inspect Playbook</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="p-12 text-center bg-slate-900/60 border border-slate-800 rounded-2xl text-slate-500 text-xs">
          No playbooks currently indexed in repository. Click "Ingest New Playbook" to register one.
        </div>
      )}

      {/* Inspect Modal */}
      {selectedDoc && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[85vh] overflow-y-auto p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div>
                <span className="text-xs font-mono text-cyan-400 font-bold">{selectedDoc.document_id}</span>
                <h3 className="text-base font-bold text-white mt-0.5">{selectedDoc.title}</h3>
              </div>
              <button
                onClick={() => setSelectedDoc(null)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 p-3 bg-slate-950 rounded-xl border border-slate-800 font-mono text-[11px]">
                <div>Version: <span className="text-cyan-300">v{selectedDoc.document_version}</span></div>
                <div>Status: <span className="text-emerald-400">{selectedDoc.status}</span></div>
                <div>Owner: <span className="text-cyan-300">{(selectedDoc.metadata as any)?.owner || 'SecOps IR'}</span></div>
                <div>Updated: <span className="text-slate-300">{formatRelativeTime(selectedDoc.created_at)}</span></div>
              </div>

              <div>
                <h4 className="text-xs font-bold uppercase text-slate-400 mb-2">Playbook Guidelines & Commands</h4>
                <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 text-slate-200 text-xs leading-relaxed max-h-96 overflow-y-auto prose prose-invert max-w-none">
                  <ReactMarkdown
                    remarkPlugins={[remarkGfm]}
                    components={{
                      pre({ children }) {
                        return (
                          <pre className="p-3 rounded-lg bg-[#070b13] border border-[#172133] text-xs font-mono text-cyan-300 overflow-x-auto my-2">
                            {children}
                          </pre>
                        );
                      },
                      code({ className, children, ...props }) {
                        return (
                          <code className="px-1.5 py-0.5 rounded bg-[#0e1626] font-mono text-xs text-cyan-300" {...props}>
                            {children}
                          </code>
                        );
                      },
                    }}
                  >
                    {selectedDoc.content || selectedDoc.content_summary || 'No playbook markdown content registered.'}
                  </ReactMarkdown>
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setSelectedDoc(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Upload Modal */}
      {isUploading && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <h3 className="text-base font-bold text-white">Ingest Security Playbook</h3>
              <button
                onClick={() => setIsUploading(false)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleUploadSubmit} className="space-y-4 text-xs">
              <div>
                <label className="text-slate-400 font-semibold block mb-1">Playbook Title:</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. NIST Ransomware Host Isolation Protocol"
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="text-slate-400 font-semibold block mb-1">Document Category:</label>
                <select
                  value={docType}
                  onChange={(e) => setDocType(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="playbook">Incident Response Playbook</option>
                  <option value="guidance">NIST / Regulatory Guidance</option>
                  <option value="policy">Enterprise Policy</option>
                </select>
              </div>

              <div>
                <label className="text-slate-400 font-semibold block mb-1">Playbook Instructions / Rules:</label>
                <textarea
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  placeholder="Detail step-by-step procedures, containment criteria, escalation rules..."
                  rows={6}
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="pt-3 border-t border-slate-800 flex justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setIsUploading(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs shadow-md shadow-cyan-950"
                >
                  Submit & Index
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
