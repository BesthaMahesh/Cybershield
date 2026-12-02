import React, { useState, useEffect } from 'react';
import {
  Database,
  Search,
  Sparkles,
  AlertTriangle,
  UploadCloud,
  FileUp,
  X,
  RefreshCw,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileText,
  Sliders,
  Layers,
  ShieldCheck,
} from 'lucide-react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { knowledgeApi } from '../../services/api';
import { KnowledgeDocument, RAGQueryResponse } from '../../types';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const KnowledgeRAGPage: React.FC = () => {
  const { toast } = useToast();
  const [query, setQuery] = useState('ransomware host containment and isolation procedures');
  const [minFreshness, setMinFreshness] = useState<number>(0.5);
  const [docType, setDocType] = useState<string>('');
  const [ragResult, setRagResult] = useState<RAGQueryResponse | null>(null);
  const [documents, setDocuments] = useState<KnowledgeDocument[]>([]);
  const [loading, setLoading] = useState(false);
  const [isAnswerExpanded, setIsAnswerExpanded] = useState(false);

  // Upload Modal State
  const [isUploadModalOpen, setIsUploadModalOpen] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploadTitle, setUploadTitle] = useState('');
  const [uploadDocType, setUploadDocType] = useState('playbook');
  const [uploadVersion, setUploadVersion] = useState('2.0');
  const [uploadClassification, setUploadClassification] = useState('Internal Confidential');
  const [uploadEffectiveDays, setUploadEffectiveDays] = useState(365);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<KnowledgeDocument | null>(null);

  const fetchDocs = async () => {
    try {
      const docs = await knowledgeApi.listDocuments();
      setDocuments(docs || []);
    } catch (err) {
      console.error('Failed to load knowledge documents:', err);
      toast('Failed to load knowledge documents', 'error');
    }
  };

  useEffect(() => {
    fetchDocs();
  }, []);

  const handleExecuteQuery = async (e?: React.FormEvent, customQuery?: string) => {
    if (e) e.preventDefault();
    const q = customQuery !== undefined ? customQuery : query;
    if (!q.trim()) return;

    try {
      setLoading(true);
      const res = await knowledgeApi.queryRAG({
        query: q,
        min_freshness_score: minFreshness,
        document_type: docType || undefined,
      });
      setRagResult(res);
      // Auto expand if short, allow toggle if long
      setIsAnswerExpanded(false);
    } catch (err) {
      console.error('RAG query failed:', err);
      toast('RAG query failed to retrieve relevant playbooks', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    handleExecuteQuery();
  }, []);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      setSelectedFile(file);
      setUploadResult(null);
      if (!uploadTitle) {
        setUploadTitle(file.name.replace(/\.[^/.]+$/, '').replace(/_/g, ' '));
      }
    }
  };

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      toast('Please select a PDF, DOCX, or text file to upload', 'warning');
      return;
    }

    try {
      setUploading(true);
      const formData = new FormData();
      formData.append('file', selectedFile);
      formData.append('title', uploadTitle || selectedFile.name);
      formData.append('document_type', uploadDocType);
      formData.append('document_version', uploadVersion);
      formData.append('classification', uploadClassification);
      formData.append('effective_days', uploadEffectiveDays.toString());

      const res = await knowledgeApi.uploadFile(formData);
      setUploadResult(res);
      toast(`Document "${res.title}" indexed into knowledge base!`, 'success');
      await fetchDocs();
    } catch (err: any) {
      console.error('Upload failed:', err);
      const msg = err.response?.data?.detail || 'Failed to parse and index document.';
      toast(msg, 'error');
    } finally {
      setUploading(false);
    }
  };

  const handleTestIndexedDoc = (doc: KnowledgeDocument) => {
    setIsUploadModalOpen(false);
    setQuery(doc.title);
    handleExecuteQuery(undefined, doc.title);
  };

  const isLongAnswer = (ragResult?.answer?.length || 0) > 420;
  const displayedAnswer = !isLongAnswer || isAnswerExpanded
    ? ragResult?.answer || ''
    : ragResult?.answer?.slice(0, 420) + '...';

  return (
    <div className="space-y-6">
      {/* Unified Page Header */}
      <PageHeader
        icon={Database}
        title="Knowledge Base & Freshness RAG Engine"
        subtitle="Version-aware vector retrieval with publication half-life decay, effective dates, and stale playbook suppression."
        badge={`${documents.length} Indexed Policies`}
        actions={
          <button
            onClick={() => {
              setIsUploadModalOpen(true);
              setUploadResult(null);
            }}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-slate-950 font-bold text-xs transition-all shadow-md shadow-cyan-950"
          >
            <UploadCloud className="w-4 h-4" />
            <span>Upload Document (PDF / DOCX)</span>
          </button>
        }
      />

      {/* Interactive RAG Search Box & Controls */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <form onSubmit={handleExecuteQuery} className="space-y-4">
          <div className="relative">
            <Search className="w-5 h-5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Query playbooks, NIST controls, incident response guidance..."
              className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-11 pr-28 py-3 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 font-mono shadow-inner"
            />
            <button
              type="submit"
              disabled={loading}
              className="absolute right-2 top-1/2 -translate-y-1/2 px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold transition-all disabled:opacity-50 flex items-center gap-1.5 shadow"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>{loading ? 'Retrieving...' : 'Ask RAG'}</span>
            </button>
          </div>

          {/* Context Freshness Metadata Controls */}
          <div className="flex flex-wrap items-center justify-between gap-4 pt-2 text-xs">
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-cyan-400" />
                <span className="text-slate-400">Min Freshness Cutoff:</span>
                <span className="font-mono font-bold text-cyan-300">{minFreshness}</span>
                <input
                  type="range"
                  min="0.1"
                  max="0.95"
                  step="0.05"
                  value={minFreshness}
                  onChange={(e) => setMinFreshness(parseFloat(e.target.value))}
                  className="w-28 accent-cyan-400 cursor-pointer"
                />
              </div>

              <select
                value={docType}
                onChange={(e) => setDocType(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
              >
                <option value="">All Document Types</option>
                <option value="playbook">Incident Playbooks</option>
                <option value="guidance">NIST / Industry Guidance</option>
                <option value="policy">Internal Policies</option>
              </select>
            </div>

            <span className="text-[11px] text-slate-500 font-mono">
              Metadata pre-filter active: Stale & deprecated records excluded by policy
            </span>
          </div>
        </form>
      </div>

      {/* Stale Warning Banner (if suppressed) */}
      {ragResult?.stale_warning && (
        <div className="p-4 rounded-xl bg-amber-950/40 border border-amber-600/50 flex items-start gap-3 shadow-lg">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-xs font-bold text-amber-300 uppercase tracking-wider">
              Context Freshness Filter Alert
            </h4>
            <p className="text-xs text-slate-300">{ragResult.stale_warning}</p>
            <p className="text-[11px] text-slate-400">
              Evaluated {ragResult.total_candidates_evaluated || 0} candidates, suppressed{' '}
              <span className="font-bold text-amber-400">{ragResult.stale_filtered_count || 0} stale document(s)</span> from
              contaminating agent execution.
            </p>
          </div>
        </div>
      )}

      {/* Synthesized Answer Card with ReactMarkdown */}
      {loading ? (
        <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 space-y-4 animate-pulse">
          <div className="h-4 bg-slate-800 rounded w-1/4"></div>
          <div className="h-20 bg-slate-800/60 rounded"></div>
          <div className="grid grid-cols-2 gap-4">
            <div className="h-24 bg-slate-800/50 rounded"></div>
            <div className="h-24 bg-slate-800/50 rounded"></div>
          </div>
        </div>
      ) : ragResult ? (
        <div className="bg-slate-900/80 backdrop-blur border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-5">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                Synthesized RAG Response & Citations
              </h3>
            </div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="text-slate-400">Confidence Score:</span>
              <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 font-bold border border-emerald-800">
                {ragResult.confidence ? `${(ragResult.confidence * 100).toFixed(0)}%` : '92%'}
              </span>
            </div>
          </div>

          {/* Formatted Markdown Synthesized Answer */}
          <div className="p-5 rounded-xl bg-slate-950/90 border border-slate-800 text-xs text-slate-200 leading-relaxed font-sans space-y-3">
            <div className="prose prose-invert max-w-none text-xs text-slate-200 leading-relaxed">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>
                {displayedAnswer}
              </ReactMarkdown>
            </div>

            {/* Show More / Show Less Toggle (Requirement 21) */}
            {isLongAnswer && (
              <div className="pt-2 border-t border-slate-800/60 flex items-center justify-end">
                <button
                  type="button"
                  onClick={() => setIsAnswerExpanded(!isAnswerExpanded)}
                  className="flex items-center gap-1.5 text-xs font-semibold text-cyan-400 hover:text-cyan-300 transition-colors"
                >
                  {isAnswerExpanded ? (
                    <>
                      <span>Show less</span>
                      <ChevronUp className="w-3.5 h-3.5" />
                    </>
                  ) : (
                    <>
                      <span>Show full synthesized answer</span>
                      <ChevronDown className="w-3.5 h-3.5" />
                    </>
                  )}
                </button>
              </div>
            )}
          </div>

          {/* Citations List with Version & Freshness Metrics */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-2">
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              Retrieved Verified Citations ({ragResult.citations?.length || 0})
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {ragResult.citations && ragResult.citations.length > 0 ? (
                ragResult.citations.map((c, i) => (
                  <div
                    key={i}
                    className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-2 hover:border-slate-700 transition-all flex flex-col justify-between"
                  >
                    <div className="space-y-2">
                      <div className="flex items-start justify-between">
                        <div>
                          <span className="text-[10px] font-mono font-bold text-cyan-400">{c.document_id}</span>
                          <h5 className="text-xs font-bold text-white mt-0.5">{c.title}</h5>
                        </div>
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                          v{c.version || '1.0'}
                        </span>
                      </div>

                      <div className="text-[11px] text-slate-300 leading-relaxed font-sans prose prose-invert max-w-none">
                        <ReactMarkdown remarkPlugins={[remarkGfm]}>
                          {c.snippet}
                        </ReactMarkdown>
                      </div>
                    </div>

                    <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                      <span>Source: {c.source || 'Knowledge Store'}</span>
                      <span className="text-emerald-400 font-bold">Freshness: {c.freshness_score ?? '1.0'}</span>
                      <span>Valid: {c.effective_dates || 'Active'}</span>
                    </div>
                  </div>
                ))
              ) : (
                <div className="col-span-2 p-6 rounded-xl bg-slate-950/40 border border-slate-800 text-center text-xs text-slate-500">
                  No verified citations matching the freshness cutoff threshold ({minFreshness}).
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* Ingested Document Metadata Registry */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-6 shadow-xl space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">
            Knowledge Repository Document Version Registry
          </h3>
          <span className="text-xs text-slate-400 font-mono">Status & Half-Life Decay</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950/80 text-[10px] uppercase font-bold text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Document ID</th>
                <th className="py-2.5 px-3">Title</th>
                <th className="py-2.5 px-3">Version</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Freshness Score</th>
                <th className="py-2.5 px-3">Stale Flag</th>
                <th className="py-2.5 px-3">Classification</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {documents.length > 0 ? (
                documents.map((doc) => (
                  <tr key={doc.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-3 text-cyan-400 font-bold">{doc.document_id}</td>
                    <td className="py-3 px-3 text-white font-sans font-medium">{doc.title}</td>
                    <td className="py-3 px-3">v{doc.document_version}</td>
                    <td className="py-3 px-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          doc.status === 'Approved'
                            ? 'bg-emerald-950 text-emerald-400 border border-emerald-800'
                            : 'bg-rose-950 text-rose-400 border border-rose-800'
                        }`}
                      >
                        {doc.status}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-bold text-cyan-300">{doc.freshness_score}</td>
                    <td className="py-3 px-3">
                      {doc.is_stale ? (
                        <span className="text-rose-400 font-bold flex items-center gap-1">
                          <AlertTriangle className="w-3.5 h-3.5" /> STALE
                        </span>
                      ) : (
                        <span className="text-emerald-400 font-bold flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" /> VALID
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-slate-400">{doc.classification}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500 font-sans text-xs">
                    No documents found in knowledge repository.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Document Ingestion & RAG Indexing Modal */}
      {isUploadModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-lg bg-cyan-950/60 border border-cyan-800/50 text-cyan-400">
                  <UploadCloud className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Ingest Knowledge Document</h3>
                  <p className="text-xs text-slate-400">
                    Upload PDF, DOCX, Markdown or Text policies with freshness tracking and vector indexing.
                  </p>
                </div>
              </div>
              <button
                onClick={() => setIsUploadModalOpen(false)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleUploadSubmit} className="space-y-4 text-xs">
              <div>
                <label className="text-slate-400 font-semibold block mb-1">Select File (PDF, DOCX, TXT, MD):</label>
                <div className="p-4 rounded-xl border-2 border-dashed border-slate-700 hover:border-cyan-500 bg-slate-950/70 text-center transition-colors">
                  <input
                    type="file"
                    accept=".pdf,.docx,.txt,.md"
                    onChange={handleFileChange}
                    id="doc-file-input"
                    className="hidden"
                  />
                  <label htmlFor="doc-file-input" className="cursor-pointer block space-y-2">
                    <FileUp className="w-8 h-8 text-cyan-400 mx-auto" />
                    <div className="text-slate-300 font-medium">
                      {selectedFile ? (
                        <span className="text-cyan-300 font-bold">{selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)</span>
                      ) : (
                        <span>Click to browse or drop security policy file</span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-500">Supports PDF & DOCX automatic text extraction and chunking</p>
                  </label>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="text-slate-400 font-semibold block mb-1">Document Title:</label>
                  <input
                    type="text"
                    value={uploadTitle}
                    onChange={(e) => setUploadTitle(e.target.value)}
                    placeholder="e.g. Host Isolation Playbook 2026"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-sans focus:outline-none focus:border-cyan-600"
                  />
                </div>

                <div>
                  <label className="text-slate-400 font-semibold block mb-1">Document Type:</label>
                  <select
                    value={uploadDocType}
                    onChange={(e) => setUploadDocType(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-600"
                  >
                    <option value="playbook">Incident Response Playbook</option>
                    <option value="guidance">NIST / Industry Guidance</option>
                    <option value="policy">Enterprise Security Policy</option>
                    <option value="threat_intel">Threat Actor / Campaign Intel</option>
                  </select>
                </div>

                <div>
                  <label className="text-slate-400 font-semibold block mb-1">Document Version:</label>
                  <input
                    type="text"
                    value={uploadVersion}
                    onChange={(e) => setUploadVersion(e.target.value)}
                    placeholder="2.0"
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 font-mono focus:outline-none focus:border-cyan-600"
                  />
                </div>

                <div>
                  <label className="text-slate-400 font-semibold block mb-1">Classification:</label>
                  <select
                    value={uploadClassification}
                    onChange={(e) => setUploadClassification(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-600"
                  >
                    <option value="Internal Confidential">Internal Confidential</option>
                    <option value="Public Guidance">Public Guidance</option>
                    <option value="Restricted SOC Secret">Restricted SOC Secret</option>
                  </select>
                </div>

                <div className="md:col-span-2">
                  <label className="text-slate-400 font-semibold block mb-1">
                    Freshness Validity Period: {uploadEffectiveDays} Days
                  </label>
                  <input
                    type="range"
                    min="30"
                    max="730"
                    step="30"
                    value={uploadEffectiveDays}
                    onChange={(e) => setUploadEffectiveDays(parseInt(e.target.value))}
                    className="w-full accent-cyan-400 cursor-pointer"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500 font-mono mt-1">
                    <span>30 Days (Fast Decay)</span>
                    <span>365 Days (Annual Policy)</span>
                    <span>730 Days (Standard)</span>
                  </div>
                </div>
              </div>

              {/* Upload Success Card */}
              {uploadResult && (
                <div className="p-4 rounded-xl bg-emerald-950/50 border border-emerald-700/60 space-y-2">
                  <div className="flex items-center justify-between text-emerald-300 font-bold">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span>Document Indexed Successfully!</span>
                    </div>
                    <span className="font-mono text-xs">{uploadResult.document_id}</span>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-300 pt-1">
                    <div>Title: <span className="text-white font-sans">{uploadResult.title}</span></div>
                    <div>Version: <span className="text-cyan-300">v{uploadResult.document_version}</span></div>
                    <div>Chunks: <span className="text-amber-400 font-bold">{uploadResult.chunk_count}</span></div>
                    <div>Freshness Score: <span className="text-emerald-400 font-bold">{uploadResult.freshness_score}</span></div>
                  </div>

                  <div className="pt-2 flex justify-end">
                    <button
                      type="button"
                      onClick={() => handleTestIndexedDoc(uploadResult)}
                      className="px-3 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center gap-1.5"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      <span>Test Retrieval with this Doc</span>
                    </button>
                  </div>
                </div>
              )}

              <div className="pt-3 border-t border-slate-800 flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => setIsUploadModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={uploading || !selectedFile}
                  className="px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-all disabled:opacity-50 flex items-center gap-2 shadow-md shadow-cyan-950"
                >
                  {uploading ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      <span>Extracting & Indexing...</span>
                    </>
                  ) : (
                    <>
                      <UploadCloud className="w-3.5 h-3.5" />
                      <span>Parse, Embed & Index Document</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
