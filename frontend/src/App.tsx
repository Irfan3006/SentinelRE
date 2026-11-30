import React, { useEffect, useState } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { api } from "./api/client";
import type { Investigation } from "./types";
import { ThemeProvider } from "./context/ThemeContext";
import { Layout } from "./components/Layout";
import { DashboardPage } from "./pages/DashboardPage";
import { UrlIntelligencePage } from "./pages/UrlIntelligencePage";
import { InfrastructureExplorerPage } from "./pages/InfrastructureExplorerPage";
import { VtGraphExplorerPage } from "./pages/VtGraphExplorerPage";
import { SourceCodeScannerPage } from "./pages/SourceCodeScannerPage";
import { FileAnalyzerPage } from "./pages/FileAnalyzerPage";
import { MalwareDatasetPage } from "./pages/MalwareDatasetPage";
import { AutomatedLabelingPage } from "./pages/AutomatedLabelingPage";
import { OsintIntelligencePage } from "./pages/OsintIntelligencePage";
import { HyperVLabPage } from "./pages/HyperVLabPage";
import { InvestigationHistoryPage } from "./pages/InvestigationHistoryPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SettingsPage } from "./pages/SettingsPage";

export default function App() {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [activeInvestigationId, setActiveInvestigationId] = useState<number | undefined>(undefined);

  const refreshInvestigations = async () => {
    const list = await api.listInvestigations();
    setInvestigations(list);
  };

  useEffect(() => {
    refreshInvestigations().catch(() => {});
  }, []);

  const handleCaseCreated = (id: number) => {
    setActiveInvestigationId(id);
    refreshInvestigations().catch(() => {});
  };

  const handleNewInvestigation = async () => {
    const inv = await api.createInvestigation({ title: `Investigation ${new Date().toLocaleTimeString()}` });
    await refreshInvestigations();
    setActiveInvestigationId(inv.id);
  };

  return (
    <ThemeProvider>
      <BrowserRouter>
        <Layout
          investigations={investigations}
          activeInvestigationId={activeInvestigationId}
          onSelectInvestigation={setActiveInvestigationId}
          onNewInvestigation={handleNewInvestigation}
        >
          <Routes>
            <Route path="/" element={<DashboardPage onSelectInvestigation={(id) => setActiveInvestigationId(id)} />} />
            <Route path="/urls" element={<UrlIntelligencePage activeInvestigationId={activeInvestigationId} onCaseCreated={handleCaseCreated} />} />
            <Route path="/infrastructure" element={<InfrastructureExplorerPage activeInvestigationId={activeInvestigationId} />} />
            <Route path="/graph" element={<VtGraphExplorerPage activeInvestigationId={activeInvestigationId} investigations={investigations} onSelectInvestigation={(id) => setActiveInvestigationId(id)} />} />
            <Route path="/source-scanner" element={<SourceCodeScannerPage activeInvestigationId={activeInvestigationId} onCaseCreated={handleCaseCreated} />} />
            <Route path="/file-analyzer" element={<FileAnalyzerPage activeInvestigationId={activeInvestigationId} onCaseCreated={handleCaseCreated} />} />
            <Route path="/dataset" element={<MalwareDatasetPage />} />
            <Route path="/labeling" element={<AutomatedLabelingPage />} />
            <Route path="/osint" element={<OsintIntelligencePage activeInvestigationId={activeInvestigationId} onCaseCreated={handleCaseCreated} />} />
            <Route path="/hyperv" element={<HyperVLabPage activeInvestigationId={activeInvestigationId} investigations={investigations} />} />
            <Route path="/investigations" element={<InvestigationHistoryPage investigations={investigations} refreshInvestigations={refreshInvestigations} onSelectInvestigation={(id) => setActiveInvestigationId(id)} />} />
            <Route path="/reports" element={<ReportsPage activeInvestigationId={activeInvestigationId} investigations={investigations} />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Routes>
        </Layout>
      </BrowserRouter>
    </ThemeProvider>
  );
}
