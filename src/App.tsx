import React, { useEffect, useMemo, useState } from 'react';
import { Menu, Moon, Plus, Sun } from 'lucide-react';
import {
  AppSettings,
  AssessmentRecord,
  Cvss31Metrics,
  Cvss40Metrics,
  CvssVersion,
  NavigationTab,
  OrganizationalRiskContext,
  VulnerabilityInfo,
} from './types/cvss';
import {
  calculateCvss40Score,
  DEFAULT_CVSS40_METRICS,
} from './engine/cvss40Engine';
import {
  calculateCvss31Score,
  DEFAULT_CVSS31_METRICS,
} from './engine/cvss31Engine';
import {
  DEFAULT_RISK_CONTEXT,
  SAMPLE_VULNERABILITIES,
  SampleVulnerability,
} from './constants/sampleVulnerabilities';
import {
  clearAllAssessments,
  deleteAssessmentById,
  generateAssessmentId,
  loadAssessments,
  loadSettings,
  saveAssessments,
  saveSettings,
  upsertAssessment,
} from './storage/assessmentStorage';
import { hasValidationErrors, validateVulnerabilityInfo, ValidationErrors } from './utils/validation';
import { Sidebar } from './components/Sidebar';
import { ToastContainer, ToastItem } from './components/Toast';
import { DashboardPage } from './pages/DashboardPage';
import { CalculatorPage } from './pages/CalculatorPage';
import { AnalysisPage } from './pages/AnalysisPage';
import { HistoryPage } from './pages/HistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { GuidePage } from './pages/GuidePage';
import { SettingsPage } from './pages/SettingsPage';

const EMPTY_VULN_INFO: VulnerabilityInfo = {
  name: '',
  cveId: '',
  affectedProduct: '',
  affectedVersion: '',
  description: '',
  discoveryDate: '',
  notes: '',
  category: 'Other',
  status: 'Open',
};

export const App: React.FC = () => {
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [assessments, setAssessments] = useState<AssessmentRecord[]>(() => loadAssessments());
  const [activeTab, setActiveTab] = useState<NavigationTab>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [cvssVersion, setCvssVersion] = useState<CvssVersion>(() => loadSettings().defaultCvssVersion);
  const [vulnInfo, setVulnInfo] = useState<VulnerabilityInfo>(EMPTY_VULN_INFO);
  const [validationErrors, setValidationErrors] = useState<ValidationErrors>({});
  const [metrics40, setMetrics40] = useState<Cvss40Metrics>(DEFAULT_CVSS40_METRICS);
  const [metrics31, setMetrics31] = useState<Cvss31Metrics>(DEFAULT_CVSS31_METRICS);
  const [riskContext, setRiskContext] = useState<OrganizationalRiskContext>(DEFAULT_RISK_CONTEXT);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', settings.theme);
    saveSettings(settings);
  }, [settings]);

  const notify = (message: string, type: 'success' | 'error' = 'success') => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  };

  const scoreResult = useMemo(() => {
    return cvssVersion === '4.0'
      ? calculateCvss40Score(metrics40)
      : calculateCvss31Score(metrics31);
  }, [cvssVersion, metrics40, metrics31]);

  const handleResetCalculator = () => {
    setEditingId(null);
    setVulnInfo(EMPTY_VULN_INFO);
    setValidationErrors({});
    setMetrics40(DEFAULT_CVSS40_METRICS);
    setMetrics31(DEFAULT_CVSS31_METRICS);
    setRiskContext(DEFAULT_RISK_CONTEXT);
    notify('Calculator reset to default baseline metrics.');
  };

  const handleStartNewAssessment = () => {
    setEditingId(null);
    setVulnInfo(EMPTY_VULN_INFO);
    setValidationErrors({});
    setCvssVersion(settings.defaultCvssVersion);
    setMetrics40(DEFAULT_CVSS40_METRICS);
    setMetrics31(DEFAULT_CVSS31_METRICS);
    setRiskContext(DEFAULT_RISK_CONTEXT);
    setActiveTab('calculator');
  };

  const handleSaveAssessment = () => {
    const errors = validateVulnerabilityInfo(vulnInfo);
    setValidationErrors(errors);
    if (hasValidationErrors(errors)) {
      notify('Please resolve the highlighted validation errors before saving.', 'error');
      return;
    }

    const now = new Date().toISOString();
    const existing = editingId ? assessments.find((a) => a.id === editingId) : undefined;
    const record: AssessmentRecord = {
      id: existing ? existing.id : generateAssessmentId(),
      cvssVersion,
      vulnerabilityInfo: { ...vulnInfo, name: vulnInfo.name.trim(), cveId: vulnInfo.cveId.trim().toUpperCase() },
      metrics40: cvssVersion === '4.0' ? { ...metrics40 } : undefined,
      metrics31: cvssVersion === '3.1' ? { ...metrics31 } : undefined,
      result: scoreResult,
      riskContext: { ...riskContext },
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now,
    };

    const updated = upsertAssessment(record);
    setAssessments(updated);
    setEditingId(record.id);
    setSelectedReportId(record.id);
    notify(existing ? `Updated assessment ${record.id}.` : `Saved assessment ${record.id}.`);
  };

  const handleLoadRecord = (record: AssessmentRecord, targetTab: NavigationTab = 'calculator') => {
    setEditingId(record.id);
    setCvssVersion(record.cvssVersion);
    setVulnInfo(record.vulnerabilityInfo);
    setValidationErrors({});
    if (record.cvssVersion === '4.0' && record.metrics40) {
      setMetrics40(record.metrics40);
    } else if (record.cvssVersion === '3.1' && record.metrics31) {
      setMetrics31(record.metrics31);
    }
    setRiskContext(record.riskContext);
    setSelectedReportId(record.id);
    setActiveTab(targetTab);
  };

  const handleLoadSample = (sample: SampleVulnerability) => {
    setEditingId(null);
    setCvssVersion(sample.cvssVersion);
    setVulnInfo({
      name: sample.title,
      cveId: '',
      affectedProduct: sample.affectedProduct,
      affectedVersion: sample.affectedVersion,
      description: sample.description,
      discoveryDate: '',
      notes: sample.notes,
      category: sample.category,
      status: 'Open',
    });
    setValidationErrors({});
    if (sample.cvssVersion === '4.0' && sample.metrics40) {
      setMetrics40(sample.metrics40);
    } else if (sample.cvssVersion === '3.1' && sample.metrics31) {
      setMetrics31(sample.metrics31);
    }
    setRiskContext(sample.riskContext);
    notify(`Loaded illustrative sample: ${sample.title}`);
  };

  const handleLoadSampleLibraryToHistory = () => {
    const now = Date.now();
    const records: AssessmentRecord[] = SAMPLE_VULNERABILITIES.map((sample, index) => {
      const stamp = new Date(now - (SAMPLE_VULNERABILITIES.length - index) * 86400000).toISOString();
      const result =
        sample.cvssVersion === '4.0' && sample.metrics40
          ? calculateCvss40Score(sample.metrics40)
          : calculateCvss31Score(sample.metrics31!);
      return {
        id: `VS-SAMPLE-${index + 1}`,
        cvssVersion: sample.cvssVersion,
        vulnerabilityInfo: {
          name: sample.title,
          cveId: '',
          affectedProduct: sample.affectedProduct,
          affectedVersion: sample.affectedVersion,
          description: sample.description,
          discoveryDate: stamp.slice(0, 10),
          notes: sample.notes,
          category: sample.category,
          status: index === 4 ? 'Mitigated' : index === 1 ? 'In Review' : 'Open',
        },
        metrics40: sample.metrics40,
        metrics31: sample.metrics31,
        result,
        riskContext: sample.riskContext,
        createdAt: stamp,
        updatedAt: stamp,
      };
    });
    saveAssessments(records);
    setAssessments(records);
    notify('Loaded 6 illustrative sample vulnerabilities into Assessment History.');
  };

  const handleDeleteAssessment = (id: string) => {
    const updated = deleteAssessmentById(id);
    setAssessments(updated);
    if (editingId === id) setEditingId(null);
    if (selectedReportId === id) setSelectedReportId(null);
    notify(`Deleted assessment ${id}.`);
  };

  const handleClearAllAssessments = () => {
    clearAllAssessments();
    setAssessments([]);
    setEditingId(null);
    setSelectedReportId(null);
    notify('Cleared all stored assessments.');
  };

  const handleCopyVector = async (vector: string) => {
    try {
      await navigator.clipboard.writeText(vector);
      notify('CVSS vector string copied to clipboard.');
    } catch {
      notify('Clipboard write failed in this browser context.', 'error');
    }
  };

  return (
    <div className="app-shell">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        cvssVersion={cvssVersion}
        assessmentCount={assessments.length}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="main-column">
        <header className="topbar no-print">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={17} />
            </button>
            <div className="topbar-meta">
              <span className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                VULN//SCORE
              </span>
              <span>/</span>
              <span>{settings.organizationName}</span>
            </div>
          </div>

          <div className="topbar-actions">
            <span className="pill mono" title="Active CVSS standard in calculator">
              CVSS v{cvssVersion}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              aria-label="Toggle light or dark theme"
              onClick={() =>
                setSettings({
                  ...settings,
                  theme: settings.theme === 'light' ? 'dark' : 'light',
                })
              }
            >
              {settings.theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
            </button>
            <button type="button" className="btn btn-sm btn-primary" onClick={handleStartNewAssessment}>
              <Plus size={14} /> New
            </button>
          </div>
        </header>

        <main className="main-content">
          {activeTab === 'dashboard' && (
            <DashboardPage
              assessments={assessments}
              activeVersion={cvssVersion}
              onStartNewAssessment={handleStartNewAssessment}
              onNavigate={setActiveTab}
              onOpenAssessment={(rec, tab) => handleLoadRecord(rec, tab || 'analysis')}
              onLoadSampleLibraryToHistory={handleLoadSampleLibraryToHistory}
            />
          )}

          {activeTab === 'calculator' && (
            <CalculatorPage
              cvssVersion={cvssVersion}
              onChangeVersion={setCvssVersion}
              vulnInfo={vulnInfo}
              onChangeVulnInfo={(next) => {
                setVulnInfo(next);
                if (Object.keys(validationErrors).length > 0) {
                  setValidationErrors(validateVulnerabilityInfo(next));
                }
              }}
              validationErrors={validationErrors}
              metrics40={metrics40}
              onChangeMetrics40={setMetrics40}
              metrics31={metrics31}
              onChangeMetrics31={setMetrics31}
              riskContext={riskContext}
              onChangeRiskContext={setRiskContext}
              scoreResult={scoreResult}
              editingId={editingId}
              onSaveAssessment={handleSaveAssessment}
              onResetCalculator={handleResetCalculator}
              onLoadSample={handleLoadSample}
              onCopyVector={handleCopyVector}
              onNavigate={setActiveTab}
              onNotify={notify}
            />
          )}

          {activeTab === 'analysis' && (
            <AnalysisPage
              vulnInfo={vulnInfo}
              cvssVersion={cvssVersion}
              scoreResult={scoreResult}
              metrics40={metrics40}
              metrics31={metrics31}
              riskContext={riskContext}
              assessments={assessments}
              onLoadRecord={(rec) => handleLoadRecord(rec, 'analysis')}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'history' && (
            <HistoryPage
              assessments={assessments}
              onLoadIntoCalculator={(rec) => handleLoadRecord(rec, 'calculator')}
              onOpenReport={(rec) => {
                setSelectedReportId(rec.id);
                setActiveTab('reports');
              }}
              onDeleteAssessment={handleDeleteAssessment}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'reports' && (
            <ReportsPage
              assessments={assessments}
              selectedReportId={selectedReportId}
              onSelectReportId={setSelectedReportId}
              activeDraft={{
                cvssVersion,
                vulnInfo,
                metrics40,
                metrics31,
                riskContext,
                scoreResult,
              }}
              settings={settings}
              onNotify={notify}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'guide' && <GuidePage />}

          {activeTab === 'settings' && (
            <SettingsPage
              settings={settings}
              onUpdateSettings={setSettings}
              assessments={assessments}
              onClearAllAssessments={handleClearAllAssessments}
              onNotify={notify}
            />
          )}
        </main>

        <footer className="app-footer no-print">
          <span>
            <strong className="mono">VULN//SCORE</strong> · CVSS Vulnerability Assessment System (Experiment 1 — VAPT)
          </span>
          <span>
            Implements FIRST CVSS v4.0 MacroVector Scoring &amp; CVSS v3.1 Equations
          </span>
        </footer>
      </div>

      <ToastContainer toasts={toasts} />
    </div>
  );
};

export default App;
