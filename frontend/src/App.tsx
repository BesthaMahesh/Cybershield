import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { AppLayout } from './components/layout/AppLayout';
import { DashboardPage } from './features/dashboard/DashboardPage';
import { ThreatDetectionPage } from './features/threats/ThreatDetectionPage';
import { IncidentsPage } from './features/incidents/IncidentsPage';
import { IncidentDetailPage } from './features/incidents/IncidentDetailPage';
import { AgentWorkflowsPage } from './features/agents/AgentWorkflowsPage';
import { ThreatIntelPage } from './features/intelligence/ThreatIntelPage';
import { PlaybooksPage } from './features/playbooks/PlaybooksPage';
import { KnowledgeRAGPage } from './features/knowledge/KnowledgeRAGPage';
import { ObservabilityPage } from './features/observability/ObservabilityPage';
import { ReportsPage } from './features/reports/ReportsPage';
import { EvaluationPage } from './features/evaluation/EvaluationPage';
import { MCPPage } from './features/mcp/MCPPage';
import { IntegrationsPage } from './features/integrations/IntegrationsPage';
import { AdminPage } from './features/admin/AdminPage';
import { SystemSettingsPage } from './features/settings/SystemSettingsPage';
import { ApprovalsPage } from './features/approvals/ApprovalsPage';
import { WorkbenchPage } from './features/workbench/WorkbenchPage';
import { AIAssistantPage } from './features/assistant/AIAssistantPage';
import { LoginPage } from './features/auth/LoginPage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, token, loading } = useAuth();

  if (loading) {
    return (
      <div className="h-screen w-screen bg-slate-950 flex items-center justify-center text-cyan-400 font-mono text-xs">
        Authenticating CyberShield Session...
      </div>
    );
  }

  if (!token && !user) {
    return <Navigate to="/login" replace />;
  }

  return <>{children}</>;
};

export function App() {
  return (
    <AuthProvider>
      <ToastProvider>
        <BrowserRouter>
          <Routes>
          <Route path="/login" element={<LoginPage />} />

          <Route
            path="/"
            element={
              <ProtectedRoute>
                <AppLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<DashboardPage />} />
            <Route path="threats" element={<ThreatDetectionPage />} />
            <Route path="incidents" element={<IncidentsPage />} />
            <Route path="incidents/:id" element={<IncidentDetailPage />} />
            <Route path="workbench" element={<WorkbenchPage />} />
            <Route path="approvals" element={<ApprovalsPage />} />
            <Route path="assistant" element={<AIAssistantPage />} />
            <Route path="agents" element={<AgentWorkflowsPage />} />
            <Route path="intelligence" element={<ThreatIntelPage />} />
            <Route path="playbooks" element={<PlaybooksPage />} />
            <Route path="knowledge" element={<KnowledgeRAGPage />} />
            <Route path="observability" element={<ObservabilityPage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="evaluation" element={<EvaluationPage />} />
            <Route path="mcp" element={<MCPPage />} />
            <Route path="integrations" element={<IntegrationsPage />} />
            <Route path="admin" element={<AdminPage />} />
            <Route path="settings" element={<SystemSettingsPage />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  </AuthProvider>
  );
}

export default App;
