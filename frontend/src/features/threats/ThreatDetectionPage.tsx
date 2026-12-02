import React, { useState, useEffect } from 'react';
import {
  AlertTriangle,
  Search,
  Filter,
  RefreshCw,
  ExternalLink,
  Code,
  ShieldAlert,
  ArrowRight,
  Eye,
  CheckCircle2,
  X,
  PlusCircle,
  Upload,
  FileJson,
  AlertCircle,
  Zap,
} from 'lucide-react';
import { threatsApi } from '../../services/api';
import { SecurityEvent, SampleSecurityEvent, EventIngestResponse } from '../../types';
import { SeverityBadge } from '../../components/common/SeverityBadge';
import { PageHeader } from '../../components/common/PageHeader';
import { useToast } from '../../context/ToastContext';

export const ThreatDetectionPage: React.FC = () => {
  const { success, error } = useToast();
  const [threats, setThreats] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [sourceFilter, setSourceFilter] = useState<string>('');
  const [search, setSearch] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [groupedView, setGroupedView] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<string>('Just now');

  // Ingestion Modal State
  const [isIngestModalOpen, setIsIngestModalOpen] = useState(false);
  const [samples, setSamples] = useState<SampleSecurityEvent[]>([]);
  const [rawJsonInput, setRawJsonInput] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [autoEscalate, setAutoEscalate] = useState(true);
  const [ingesting, setIngesting] = useState(false);
  const [ingestSuccess, setIngestSuccess] = useState<EventIngestResponse | null>(null);

  const fetchThreats = async () => {
    try {
      setLoading(true);
      const data = await threatsApi.listThreats({
        severity: severityFilter || undefined,
        source: sourceFilter || undefined,
        search: search || undefined,
      });
      setThreats(data);
      setLastUpdated(new Date().toLocaleTimeString());
    } catch (err) {
      console.error('Failed to load threats:', err);
      error('Failed to fetch security events');
    } finally {
      setLoading(false);
    }
  };

  const displayThreats = React.useMemo(() => {
    if (!groupedView) return threats.map((t) => ({ ...t, count: 1 }));
    const map = new Map<string, SecurityEvent & { count: number }>();
    for (const t of threats) {
      const key = `${t.event_type}-${t.affected_asset || t.source_ip || 'network'}`;
      if (map.has(key)) {
        map.get(key)!.count += 1;
      } else {
        map.set(key, { ...t, count: 1 });
      }
    }
    return Array.from(map.values());
  }, [threats, groupedView]);

  useEffect(() => {
    fetchThreats();
  }, [severityFilter, sourceFilter]);

  const handleOpenIngestModal = async () => {
    setIsIngestModalOpen(true);
    setIngestSuccess(null);
    try {
      const sampleList = await threatsApi.getSamples();
      setSamples(sampleList);
      if (sampleList.length > 0 && !rawJsonInput) {
        setRawJsonInput(JSON.stringify(sampleList[0].event, null, 2));
      }
    } catch (err) {
      console.error('Failed to load sample events:', err);
    }
  };

  const handleSelectSample = (sample: SampleSecurityEvent) => {
    setRawJsonInput(JSON.stringify(sample.event, null, 2));
    setJsonError(null);
    setIngestSuccess(null);
  };

  const handleJsonInputChange = (val: string) => {
    setRawJsonInput(val);
    setIngestSuccess(null);
    try {
      JSON.parse(val);
      setJsonError(null);
    } catch (e: any) {
      setJsonError(e.message || 'Invalid JSON syntax');
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const text = event.target?.result as string;
      handleJsonInputChange(text);
    };
    reader.readAsText(file);
  };

  const handleSubmitIngestion = async () => {
    if (jsonError || !rawJsonInput.trim()) return;

    try {
      setIngesting(true);
      const parsed = JSON.parse(rawJsonInput);
      const res = await threatsApi.ingestEvent({
        raw_event: parsed,
        auto_escalate: autoEscalate,
      });
      setIngestSuccess(res);
      success('Security event ingested and evaluated by Threat Detection Agent!');
      await fetchThreats();
    } catch (err: any) {
      console.error('Ingestion failed:', err);
      setJsonError(err.response?.data?.detail || 'Failed to ingest event');
    } finally {
      setIngesting(false);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchThreats();
  };

  return (
    <div className="space-y-6">
      {/* Standard Header Pattern (Requirement 3) */}
      <PageHeader
        icon={AlertTriangle}
        title="Threat Detection & Security Telemetry"
        subtitle="Real-time normalized stream from EDR, SIEM, Firewalls, and CloudTrail sensors."
        badge={
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-400">
            Last updated: {lastUpdated}
          </span>
        }
        actions={
          <div className="flex items-center gap-2">
            <button
              onClick={handleOpenIngestModal}
              className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-all shadow-md shadow-cyan-950 cursor-pointer"
            >
              <PlusCircle className="w-4 h-4" />
              <span>Ingest Security Event</span>
            </button>

            <button
              onClick={fetchThreats}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 transition-all cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh Telemetry</span>
            </button>
          </div>
        }
      />

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl p-4 flex flex-col md:flex-row gap-4 justify-between items-center">
        <form onSubmit={handleSearchSubmit} className="relative w-full md:w-80">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search event type, asset, or ID..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-600 font-mono"
          />
        </form>

        <div className="flex flex-wrap items-center gap-3 w-full md:w-auto">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-600"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-600"
          >
            <option value="">All Sources</option>
            <option value="CrowdStrike">CrowdStrike EDR</option>
            <option value="Palo Alto">Palo Alto NGFW</option>
            <option value="Splunk">Splunk SIEM</option>
            <option value="Defender">Microsoft Defender</option>
            <option value="AWS">AWS CloudTrail</option>
          </select>
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none px-2 py-1 bg-slate-950 border border-slate-800 rounded-lg">
            <input
              type="checkbox"
              checked={groupedView}
              onChange={(e) => setGroupedView(e.target.checked)}
              className="rounded bg-slate-900 border-[#1f293d] text-[#2563eb] w-3.5 h-3.5"
            />
            <span>Deduplicate & Group</span>
          </label>
        </div>
      </div>

      {/* Security Event Table */}
      <div className="bg-slate-900/80 border border-slate-800/80 rounded-xl shadow-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950/80 text-[10px] uppercase font-bold text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Event ID</th>
                <th className="py-3 px-4">Source Sensor</th>
                <th className="py-3 px-4">Event Description</th>
                <th className="py-3 px-4">Affected Asset</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {displayThreats.map((t) => (
                <tr key={t.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-4 text-cyan-400 font-bold">{t.event_id}</td>
                  <td className="py-3 px-4 text-slate-300 font-sans">{t.source}</td>
                  <td className="py-3 px-4 text-white font-sans font-medium flex items-center gap-2">
                    <span>{t.event_type}</span>
                    {t.count > 1 && (
                      <span className="px-1.5 py-0.2 rounded-full bg-cyan-950 text-cyan-300 font-mono font-bold text-[10px] border border-cyan-800">
                        x{t.count}
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-slate-400">{t.affected_asset || 'N/A'}</td>
                  <td className="py-3 px-4 text-slate-400">{t.source_ip || 'N/A'}</td>
                  <td className="py-3 px-4 font-sans">
                    <SeverityBadge severity={t.severity} />
                  </td>
                  <td className="py-3 px-4 text-slate-500 text-[11px]">
                    {new Date(t.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                  </td>
                  <td className="py-3 px-4 text-right font-sans">
                    <button
                      onClick={() => setSelectedEvent(t)}
                      className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-900/40 hover:text-cyan-300 border border-slate-700 transition-colors inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Inspect</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Event Details Drawer Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-2xl max-h-[85vh] overflow-y-auto shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-lg bg-cyan-950/60 border border-cyan-800/50 text-cyan-400">
                  <ShieldAlert className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">{selectedEvent.event_type}</h3>
                  <p className="text-xs text-slate-400 font-mono">Event ID: {selectedEvent.event_id}</p>
                </div>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-4 text-xs font-mono">
              <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase font-sans font-bold">Source Platform</span>
                <span className="text-slate-200 font-semibold">{selectedEvent.source}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase font-sans font-bold">Severity Rating</span>
                <SeverityBadge severity={selectedEvent.severity} />
              </div>
              <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase font-sans font-bold">Affected Host</span>
                <span className="text-cyan-300">{selectedEvent.affected_asset || 'N/A'}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase font-sans font-bold">User Identity</span>
                <span className="text-slate-200">{selectedEvent.user_identity || 'N/A'}</span>
              </div>
            </div>

            {/* Raw JSON Payload */}
            <div>
              <span className="text-xs font-bold text-slate-400 uppercase tracking-wider block mb-1">
                Telemetry Raw JSON Payload
              </span>
              <pre className="bg-slate-950 p-4 rounded-lg border border-slate-800 text-[11px] font-mono text-cyan-300 overflow-x-auto max-h-48">
                {JSON.stringify(selectedEvent.raw_payload, null, 2)}
              </pre>
            </div>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-end gap-3">
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Close
              </button>
              <a
                href={selectedEvent.raw_payload?.incident_id ? `/incidents/${selectedEvent.raw_payload.incident_id}` : '/incidents'}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-semibold flex items-center gap-2 shadow-md shadow-cyan-950"
              >
                <span>Correlate in Investigation</span>
                <ArrowRight className="w-4 h-4" />
              </a>
            </div>
          </div>
        </div>
      )}

      {/* Security Event Ingestion Modal */}
      {isIngestModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-3xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-lg bg-cyan-950/60 border border-cyan-800/50 text-cyan-400">
                  <Upload className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-white">Ingest Security Event Telemetry</h3>
                  <p className="text-xs text-slate-400">
                    Submit raw sensor JSON or select pre-configured attack templates for autonomous correlation.
                  </p>
                </div>
              </div>
              <button
                onClick={() => setIsIngestModalOpen(false)}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Template Selector & File Upload bar */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 bg-slate-950 p-3 rounded-xl border border-slate-800 text-xs">
              <div>
                <label className="text-slate-400 font-semibold block mb-1">Load Sample Incident Template:</label>
                <select
                  onChange={(e) => {
                    const found = samples.find((s) => s.label === e.target.value);
                    if (found) handleSelectSample(found);
                  }}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200 font-mono focus:border-cyan-500"
                >
                  <option value="">-- Choose Sample Attack Event --</option>
                  {samples.map((s, idx) => (
                    <option key={idx} value={s.label}>
                      {s.label} ({s.description})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="text-slate-400 font-semibold block mb-1">Or Upload JSON File:</label>
                <label className="flex items-center justify-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500 cursor-pointer text-slate-300 font-medium transition-colors">
                  <FileJson className="w-4 h-4 text-cyan-400" />
                  <span>Choose JSON Telemetry File</span>
                  <input
                    type="file"
                    accept=".json,application/json"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
              </div>
            </div>

            {/* Raw JSON Editor */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400 font-bold uppercase tracking-wider">Raw Event Payload (JSON)</span>
                {jsonError ? (
                  <span className="text-rose-400 flex items-center gap-1 font-mono text-[11px]">
                    <AlertCircle className="w-3.5 h-3.5" />
                    {jsonError}
                  </span>
                ) : (
                  <span className="text-emerald-400 flex items-center gap-1 font-mono text-[11px]">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Valid JSON
                  </span>
                )}
              </div>
              <textarea
                rows={11}
                value={rawJsonInput}
                onChange={(e) => handleJsonInputChange(e.target.value)}
                placeholder='{\n  "source": "CrowdStrike",\n  "event_type": "Suspicious Process",\n  "severity": "High"\n}'
                className="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs text-cyan-300 focus:outline-none focus:border-cyan-600 focus:ring-1 focus:ring-cyan-600"
              />
            </div>

            {/* Ingestion Options */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-slate-950/60 border border-slate-800 text-xs">
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoEscalate}
                  onChange={(e) => setAutoEscalate(e.target.checked)}
                  className="accent-cyan-500 rounded"
                />
                <span>Auto-escalate Critical / High severity events to active Incident</span>
              </label>

              <span className="text-slate-500 font-mono text-[11px]">Backend Ingestion Endpoint: /threats/ingest</span>
            </div>

            {/* Ingest Success Result Card */}
            {ingestSuccess && (
              <div className="p-4 rounded-xl bg-emerald-950/50 border border-emerald-700/60 space-y-2 text-xs">
                <div className="flex items-center justify-between text-emerald-300 font-bold">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <span>{ingestSuccess.message}</span>
                  </div>
                  <span className="font-mono text-emerald-400">Assigned ID: {ingestSuccess.event_id}</span>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono text-slate-300 pt-1">
                  <div>Source: <span className="text-cyan-300">{ingestSuccess.normalized_event?.source}</span></div>
                  <div>Event Type: <span className="text-cyan-300">{ingestSuccess.normalized_event?.event_type}</span></div>
                  <div>Alerts Raised: <span className="text-amber-400 font-bold">{ingestSuccess.generated_alerts?.length || 0}</span></div>
                  {ingestSuccess.auto_escalated_incident_id && (
                    <div className="text-rose-400 font-bold col-span-2 flex items-center gap-1.5">
                      <Zap className="w-3.5 h-3.5" />
                      Auto-Escalated to Active Incident: {ingestSuccess.auto_escalated_incident_id}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Footer Buttons */}
            <div className="pt-3 border-t border-slate-800 flex items-center justify-end gap-3">
              <button
                type="button"
                onClick={() => setIsIngestModalOpen(false)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Close
              </button>
              <button
                type="button"
                onClick={handleSubmitIngestion}
                disabled={Boolean(jsonError) || ingesting || !rawJsonInput.trim()}
                className="px-5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs transition-all disabled:opacity-50 flex items-center gap-2 shadow-md shadow-cyan-950"
              >
                {ingesting ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                    <span>Processing Ingestion...</span>
                  </>
                ) : (
                  <>
                    <Upload className="w-3.5 h-3.5" />
                    <span>Ingest & Correlate Event</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

