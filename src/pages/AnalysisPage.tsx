import React from 'react';
import { CheckCircle2, FileText, ShieldAlert, SlidersHorizontal } from 'lucide-react';
import {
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
import { SeverityBadge } from '../components/SeverityBadge';
import { ScoreScaleBar } from '../components/ScoreScaleBar';

interface AnalysisPageProps {
  vulnInfo: VulnerabilityInfo;
  cvssVersion: CvssVersion;
  scoreResult: CvssScoreResult;
  metrics40: Cvss40Metrics;
  metrics31: Cvss31Metrics;
  riskContext: OrganizationalRiskContext;
  assessments: AssessmentRecord[];
  onLoadRecord: (record: AssessmentRecord) => void;
  onNavigate: (tab: NavigationTab) => void;
}

export const AnalysisPage: React.FC<AnalysisPageProps> = ({
  vulnInfo,
  cvssVersion,
  scoreResult,
  metrics40,
  metrics31,
  riskContext,
  assessments,
  onLoadRecord,
  onNavigate,
}) => {
  const analysis = generateVulnerabilityAnalysis(
    cvssVersion,
    scoreResult,
    cvssVersion === '4.0' ? metrics40 : undefined,
    cvssVersion === '3.1' ? metrics31 : undefined,
    riskContext
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span className="pill pill-muted mono">CVSS v{cvssVersion}</span>
            <span className="pill pill-muted mono">{scoreResult.nomenclature}</span>
            <SeverityBadge severity={scoreResult.severity} score={scoreResult.score} />
          </div>
          <h1 className="page-title">Vulnerability Analysis</h1>
          <p className="page-subtitle">
            Technical exploitability, CIA boundary impact, severity rationale, and metric-grounded remediation guidance.
          </p>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          {assessments.length > 0 && (
            <select
              aria-label="Inspect saved assessment"
              className="select"
              style={{ width: 'auto', maxWidth: '240px' }}
              value=""
              onChange={(e) => {
                const found = assessments.find((a) => a.id === e.target.value);
                if (found) onLoadRecord(found);
              }}
            >
              <option value="" disabled>
                Load saved record to inspect...
              </option>
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.vulnerabilityInfo.name} ({a.result.score.toFixed(1)})
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn" onClick={() => onNavigate('calculator')}>
            <SlidersHorizontal size={14} /> Edit Metrics
          </button>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('reports')}>
            <FileText size={14} /> Open Report
          </button>
        </div>
      </div>

      {/* Top Context Card */}
      <div className="card" style={{ marginBottom: '18px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: '16px', alignItems: 'center', marginBottom: '14px' }}>
          <div>
            <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 600 }}>
              {vulnInfo.name.trim() || 'Active Calculator Vulnerability'}
            </h2>
            <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)', marginTop: '3px' }}>
              {vulnInfo.affectedProduct || 'Target Component'} {vulnInfo.affectedVersion || ''}
              {vulnInfo.cveId ? ` · ${vulnInfo.cveId}` : ''} · {vulnInfo.category}
            </div>
          </div>
          <div className="mono" style={{ fontSize: '12px', padding: '7px 12px', background: 'var(--bg-inset)', borderRadius: '10px', border: '1px solid var(--border-color)', wordBreak: 'break-all' }}>
            {scoreResult.vectorString}
          </div>
        </div>
        <ScoreScaleBar score={scoreResult.score} severity={scoreResult.severity} />
      </div>

      {/* 4 Analysis Quadrants */}
      <div className="dashboard-top-grid">
        <section className="card col-6">
          <div className="card-header">
            <h2 className="card-title">A. Exploitability Analysis</h2>
          </div>
          <ul style={{ margin: 0, paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '9px', fontSize: '13.5px' }}>
            {analysis.exploitabilityPoints.map((pt, i) => (
              <li key={i}>{pt}</li>
            ))}
          </ul>
        </section>

        <section className="card col-6">
          <div className="card-header">
            <h2 className="card-title">B. Impact Analysis</h2>
          </div>
          <ul style={{ margin: 0, paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '9px', fontSize: '13.5px' }}>
            {analysis.impactPoints.map((pt, i) => (
              <li key={i}>{pt}</li>
            ))}
          </ul>
        </section>

        <section className="card col-6">
          <div className="card-header">
            <h2 className="card-title">C. Severity Explanation</h2>
            <ShieldAlert size={16} style={{ color: 'var(--text-secondary)' }} />
          </div>
          <p style={{ margin: '0 0 14px', fontSize: '13.5px', lineHeight: 1.6 }}>
            {analysis.severityExplanation}
          </p>

          <div
            style={{
              padding: '12px 14px',
              borderRadius: '12px',
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-color)',
              fontSize: '12.5px',
            }}
          >
            <div style={{ fontWeight: 600, marginBottom: '6px' }}>
              Supplementary Organizational Risk Context
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '6px', color: 'var(--text-secondary)' }}>
              <span>Asset Criticality: <strong style={{ color: 'var(--text-primary)' }}>{riskContext.assetCriticality}</strong></span>
              <span>Business Impact: <strong style={{ color: 'var(--text-primary)' }}>{riskContext.businessImpact}</strong></span>
              <span>Exposure: <strong style={{ color: 'var(--text-primary)' }}>{riskContext.internetExposure}</strong></span>
              <span>Active Exploitation: <strong style={{ color: 'var(--text-primary)' }}>{riskContext.activeExploitationStatus}</strong></span>
            </div>
          </div>
        </section>

        <section className="card col-6">
          <div className="card-header">
            <h2 className="card-title">D. Security Recommendations</h2>
            <CheckCircle2 size={16} style={{ color: 'var(--accent-sage)' }} />
          </div>
          <ul style={{ margin: 0, paddingLeft: '18px', display: 'flex', flexDirection: 'column', gap: '9px', fontSize: '13.5px' }}>
            {analysis.recommendations.map((rec, i) => (
              <li key={i}>{rec}</li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
};
