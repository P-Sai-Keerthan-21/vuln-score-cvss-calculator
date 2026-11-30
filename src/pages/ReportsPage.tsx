import React, { useMemo, useState } from 'react';
import { Copy, Download, Printer } from 'lucide-react';
import {
  AppSettings,
  AssessmentRecord,
  Cvss31Metrics,
  Cvss40Metrics,
  CvssScoreResult,
  CvssVersion,
  NavigationTab,
  OrganizationalRiskContext,
  VulnerabilityInfo,
} from '../types/cvss';
import { generateVulnerabilityAnalysis } from '../engine/vulnerabilityAnalysis';
import { buildAssessmentTextSummary, exportAssessmentJson } from '../utils/reportGenerator';
import { SeverityBadge } from '../components/SeverityBadge';
import { CVSS40_METRIC_DEFINITIONS } from '../constants/cvss40Metrics';
import { CVSS31_METRIC_DEFINITIONS } from '../constants/cvss31Metrics';

interface ReportsPageProps {
  assessments: AssessmentRecord[];
  selectedReportId: string | null;
  onSelectReportId: (id: string | null) => void;
  activeDraft: {
    cvssVersion: CvssVersion;
    vulnInfo: VulnerabilityInfo;
    metrics40: Cvss40Metrics;
    metrics31: Cvss31Metrics;
    riskContext: OrganizationalRiskContext;
    scoreResult: CvssScoreResult;
  };
  settings: AppSettings;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onNavigate: (tab: NavigationTab) => void;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({
  assessments,
  selectedReportId,
  onSelectReportId,
  activeDraft,
  settings,
  onNotify,
  onNavigate,
}) => {
  const [sourceMode, setSourceMode] = useState<'saved' | 'draft'>(
    selectedReportId ? 'saved' : assessments.length > 0 ? 'saved' : 'draft'
  );

  const activeRecord: AssessmentRecord | null = useMemo(() => {
    if (sourceMode === 'saved' && assessments.length > 0) {
      const found = assessments.find((a) => a.id === selectedReportId) || assessments[0];
      return found;
    }
    if (!activeDraft.vulnInfo.name.trim()) {
      return null;
    }
    const now = new Date().toISOString();
    return {
      id: 'DRAFT-UNSAVED',
      cvssVersion: activeDraft.cvssVersion,
      vulnerabilityInfo: activeDraft.vulnInfo,
      metrics40: activeDraft.cvssVersion === '4.0' ? activeDraft.metrics40 : undefined,
      metrics31: activeDraft.cvssVersion === '3.1' ? activeDraft.metrics31 : undefined,
      result: activeDraft.scoreResult,
      riskContext: activeDraft.riskContext,
      createdAt: now,
      updatedAt: now,
    };
  }, [sourceMode, assessments, selectedReportId, activeDraft]);

  const analysis = useMemo(() => {
    if (!activeRecord) return null;
    return generateVulnerabilityAnalysis(
      activeRecord.cvssVersion,
      activeRecord.result,
      activeRecord.metrics40,
      activeRecord.metrics31,
      activeRecord.riskContext
    );
  }, [activeRecord]);

  const handlePrint = () => {
    if (!activeRecord) return;
    window.print();
  };

  const handleCopySummary = async () => {
    if (!activeRecord) return;
    try {
      const summary = buildAssessmentTextSummary(activeRecord);
      await navigator.clipboard.writeText(summary);
      onNotify('Assessment report summary copied to clipboard.');
    } catch {
      onNotify('Clipboard access denied by browser.', 'error');
    }
  };

  const metricRows = useMemo(() => {
    if (!activeRecord) return [];
    if (activeRecord.cvssVersion === '4.0' && activeRecord.metrics40) {
      return CVSS40_METRIC_DEFINITIONS.filter((def) => activeRecord.metrics40![def.key] !== 'X').map((def) => {
        const val = activeRecord.metrics40![def.key];
        const opt = def.options.find((o) => o.value === val);
        return {
          group: def.group,
          key: def.key,
          name: def.name,
          valueLabel: opt?.label || val,
        };
      });
    }
    if (activeRecord.cvssVersion === '3.1' && activeRecord.metrics31) {
      return CVSS31_METRIC_DEFINITIONS.filter((def) => activeRecord.metrics31![def.key] !== 'X').map((def) => {
        const val = activeRecord.metrics31![def.key];
        const opt = def.options.find((o) => o.value === val);
        return {
          group: def.group,
          key: def.key,
          name: def.name,
          valueLabel: opt?.label || val,
        };
      });
    }
    return [];
  }, [activeRecord]);

  return (
    <div>
      <div className="page-header no-print">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span className="pill pill-muted">Laboratory Submission Format</span>
          </div>
          <h1 className="page-title">Vulnerability Assessment Report</h1>
          <p className="page-subtitle">
            Formal CVSS assessment document ready for printing, Save as PDF, or clipboard summary export.
          </p>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          {assessments.length > 0 && (
            <select
              aria-label="Select saved assessment for report"
              className="select"
              style={{ width: 'auto', maxWidth: '240px' }}
              value={sourceMode === 'saved' ? activeRecord?.id || assessments[0].id : '__draft__'}
              onChange={(e) => {
                if (e.target.value === '__draft__') {
                  setSourceMode('draft');
                } else {
                  setSourceMode('saved');
                  onSelectReportId(e.target.value);
                }
              }}
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} — {a.vulnerabilityInfo.name}
                </option>
              ))}
              <option value="__draft__">Active Calculator Draft</option>
            </select>
          )}

          <button type="button" className="btn" disabled={!activeRecord} onClick={handleCopySummary}>
            <Copy size={14} /> Copy Summary
          </button>
          <button
            type="button"
            className="btn"
            disabled={!activeRecord}
            onClick={() => activeRecord && exportAssessmentJson(activeRecord)}
          >
            <Download size={14} /> Export JSON
          </button>
          <button type="button" className="btn" disabled={!activeRecord} onClick={handlePrint}>
            <Printer size={14} /> Print Report
          </button>
          <button type="button" className="btn btn-primary" disabled={!activeRecord} onClick={handlePrint}>
            Save as PDF
          </button>
        </div>
      </div>

      {!activeRecord || !analysis ? (
        <div className="card" style={{ padding: '42px 24px', textAlign: 'center' }}>
          <h2 style={{ margin: '0 0 8px', fontSize: '18px' }}>No Complete Assessment Selected</h2>
          <p style={{ margin: '0 0 18px', fontSize: '13.5px', color: 'var(--text-secondary)', maxWidth: '520px', marginInline: 'auto' }}>
            To avoid generating incomplete reports with missing data, enter a Vulnerability Name and metrics in the CVSS Calculator or select a saved assessment from History.
          </p>
          <button type="button" className="btn btn-teal" onClick={() => onNavigate('calculator')}>
            Go to CVSS Calculator
          </button>
        </div>
      ) : (
        <article className="card print-sheet" style={{ padding: '32px 34px' }}>
          {/* Report Masthead */}
          <header
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: '16px',
              paddingBottom: '20px',
              borderBottom: '1px solid var(--border-color)',
              marginBottom: '24px',
            }}
          >
            <div>
              <div className="mono" style={{ fontSize: '11.5px', fontWeight: 600, letterSpacing: '0.06em', color: 'var(--text-secondary)' }}>
                VULN//SCORE · {settings.organizationName}
              </div>
              <h2 className="serif-heading" style={{ fontSize: '28px', marginTop: '6px' }}>
                {activeRecord.vulnerabilityInfo.name}
              </h2>
              <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)', marginTop: '6px' }}>
                {settings.courseLabel} · Assessor: {settings.assessorName}
              </div>
            </div>

            <div style={{ textAlign: 'right' }}>
              <div className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                Assessment ID: <strong>{activeRecord.id}</strong>
              </div>
              <div className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '3px' }}>
                Date: {new Date(activeRecord.updatedAt).toLocaleString()}
              </div>
              <div style={{ marginTop: '8px' }}>
                <SeverityBadge severity={activeRecord.result.severity} score={activeRecord.result.score} />
              </div>
            </div>
          </header>

          {/* Score Summary Band */}
          <section
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
              gap: '12px',
              padding: '16px 18px',
              borderRadius: '14px',
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-color)',
              marginBottom: '24px',
            }}
          >
            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>CVSS Version</div>
              <div className="mono" style={{ fontWeight: 600, marginTop: '2px' }}>
                CVSS v{activeRecord.cvssVersion} ({activeRecord.result.nomenclature})
              </div>
            </div>
            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Final Score</div>
              <div className="mono" style={{ fontWeight: 600, fontSize: '18px', marginTop: '2px' }}>
                {activeRecord.result.score.toFixed(1)} / 10.0 ({activeRecord.result.severity})
              </div>
            </div>
            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Base Score</div>
              <div className="mono" style={{ fontWeight: 600, marginTop: '2px' }}>
                {activeRecord.result.baseScore.toFixed(1)}
              </div>
            </div>
            <div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Status</div>
              <div style={{ fontWeight: 600, marginTop: '2px' }}>{activeRecord.vulnerabilityInfo.status}</div>
            </div>
            <div style={{ gridColumn: '1 / -1', paddingTop: '8px', borderTop: '1px solid var(--border-color)' }}>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Standardized Vector String</div>
              <div className="mono" style={{ fontSize: '12.5px', fontWeight: 500, wordBreak: 'break-all', marginTop: '3px' }}>
                {activeRecord.result.vectorString}
              </div>
            </div>
          </section>

          {/* Vulnerability Details */}
          <section style={{ marginBottom: '24px' }}>
            <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
              1. Vulnerability Details
            </h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px', fontSize: '13px', marginBottom: '12px' }}>
              <div><strong>CVE Identifier:</strong> <span className="mono">{activeRecord.vulnerabilityInfo.cveId || 'Not Assigned'}</span></div>
              <div><strong>Category:</strong> {activeRecord.vulnerabilityInfo.category}</div>
              <div><strong>Affected Product:</strong> {activeRecord.vulnerabilityInfo.affectedProduct || 'Not Specified'}</div>
              <div><strong>Affected Version:</strong> <span className="mono">{activeRecord.vulnerabilityInfo.affectedVersion || 'Not Specified'}</span></div>
              <div><strong>Discovery Date:</strong> <span className="mono">{activeRecord.vulnerabilityInfo.discoveryDate || 'Not Specified'}</span></div>
            </div>
            {activeRecord.vulnerabilityInfo.description && (
              <p style={{ margin: '0 0 8px', fontSize: '13.5px' }}>
                <strong>Description:</strong> {activeRecord.vulnerabilityInfo.description}
              </p>
            )}
            {activeRecord.vulnerabilityInfo.notes && (
              <p style={{ margin: 0, fontSize: '13.5px', color: 'var(--text-secondary)' }}>
                <strong>Assessment Notes:</strong> {activeRecord.vulnerabilityInfo.notes}
              </p>
            )}
          </section>

          {/* Selected Metrics Table */}
          <section style={{ marginBottom: '24px' }}>
            <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
              2. Selected CVSS Metrics
            </h3>
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Abbr</th>
                    <th>Metric Name</th>
                    <th>Selected Value</th>
                  </tr>
                </thead>
                <tbody>
                  {metricRows.map((row) => (
                    <tr key={row.key}>
                      <td style={{ color: 'var(--text-secondary)', fontSize: '12px' }}>{row.group}</td>
                      <td className="mono" style={{ fontWeight: 600 }}>{row.key}</td>
                      <td>{row.name}</td>
                      <td className="mono">{row.valueLabel}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Exploitability & Impact */}
          <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '20px', marginBottom: '24px' }}>
            <div>
              <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
                3. Exploitability Analysis
              </h3>
              <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                {analysis.exploitabilityPoints.map((p, i) => (
                  <li key={i}>{p}</li>
                ))}
              </ul>
            </div>
            <div>
              <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
                4. Impact Analysis
              </h3>
              <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                {analysis.impactPoints.map((p, i) => (
                  <li key={i}>{p}</li>
                ))}
              </ul>
            </div>
          </section>

          {/* Severity Rationale & Organizational Risk */}
          <section style={{ marginBottom: '24px' }}>
            <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 8px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
              5. Severity Rationale &amp; Organizational Risk Context
            </h3>
            <p style={{ margin: '0 0 12px', fontSize: '13.5px' }}>{analysis.severityExplanation}</p>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
                gap: '8px',
                padding: '12px 14px',
                borderRadius: '12px',
                backgroundColor: 'var(--bg-inset)',
                fontSize: '12.5px',
              }}
            >
              <div><strong>Asset Criticality:</strong> {activeRecord.riskContext.assetCriticality}</div>
              <div><strong>Business Impact:</strong> {activeRecord.riskContext.businessImpact}</div>
              <div><strong>Internet Exposure:</strong> {activeRecord.riskContext.internetExposure}</div>
              <div><strong>Exploit Code:</strong> {activeRecord.riskContext.exploitCodeAvailability}</div>
              <div><strong>Active Exploitation:</strong> {activeRecord.riskContext.activeExploitationStatus}</div>
              <div style={{ gridColumn: '1 / -1' }}>
                <strong>Existing Controls:</strong> {activeRecord.riskContext.existingSecurityControls || 'None documented'}
              </div>
            </div>
          </section>

          {/* Recommendations */}
          <section>
            <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.04em', color: 'var(--text-secondary)' }}>
              6. Remediation Recommendations
            </h3>
            <ol style={{ margin: 0, paddingLeft: '20px', fontSize: '13.5px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {analysis.recommendations.map((rec, i) => (
                <li key={i}>{rec}</li>
              ))}
            </ol>
          </section>
        </article>
      )}
    </div>
  );
};
