import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  Copy,
  FileSearch,
  FileText,
  Info,
  RotateCcw,
  Save,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  AssessmentStatus,
  Cvss31Metrics,
  Cvss40Metrics,
  CvssScoreResult,
  CvssVersion,
  NavigationTab,
  OrganizationalRiskContext,
  VulnerabilityCategory,
  VulnerabilityInfo,
} from '../types/cvss';
import { CVSS40_METRIC_DEFINITIONS } from '../constants/cvss40Metrics';
import { CVSS31_METRIC_DEFINITIONS } from '../constants/cvss31Metrics';
import { SAMPLE_VULNERABILITIES, SampleVulnerability } from '../constants/sampleVulnerabilities';
import { parseCvssVector } from '../engine/vectorParser';
import { ValidationErrors } from '../utils/validation';
import { SeverityBadge } from '../components/SeverityBadge';
import { ScoreScaleBar } from '../components/ScoreScaleBar';

interface CalculatorPageProps {
  cvssVersion: CvssVersion;
  onChangeVersion: (v: CvssVersion) => void;
  vulnInfo: VulnerabilityInfo;
  onChangeVulnInfo: (next: VulnerabilityInfo) => void;
  validationErrors: ValidationErrors;
  metrics40: Cvss40Metrics;
  onChangeMetrics40: (next: Cvss40Metrics) => void;
  metrics31: Cvss31Metrics;
  onChangeMetrics31: (next: Cvss31Metrics) => void;
  riskContext: OrganizationalRiskContext;
  onChangeRiskContext: (next: OrganizationalRiskContext) => void;
  scoreResult: CvssScoreResult;
  editingId: string | null;
  onSaveAssessment: () => void;
  onResetCalculator: () => void;
  onLoadSample: (sample: SampleVulnerability) => void;
  onCopyVector: (vector: string) => void;
  onNavigate: (tab: NavigationTab) => void;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const CATEGORIES: VulnerabilityCategory[] = [
  'Injection',
  'Cross-Site Scripting',
  'Remote Code Execution',
  'Authentication & Access',
  'Denial of Service',
  'Path Traversal',
  'Cryptographic & Config',
  'Other',
];

const STATUSES: AssessmentStatus[] = ['Open', 'In Review', 'Mitigated', 'Accepted'];

export const CalculatorPage: React.FC<CalculatorPageProps> = ({
  cvssVersion,
  onChangeVersion,
  vulnInfo,
  onChangeVulnInfo,
  validationErrors,
  metrics40,
  onChangeMetrics40,
  metrics31,
  onChangeMetrics31,
  riskContext,
  onChangeRiskContext,
  scoreResult,
  editingId,
  onSaveAssessment,
  onResetCalculator,
  onLoadSample,
  onCopyVector,
  onNavigate,
  onNotify,
}) => {
  const [vectorInput, setVectorInput] = useState('');
  const [vectorParseError, setVectorParseError] = useState<string | null>(null);
  const [showVectorPaste, setShowVectorPaste] = useState(false);

  const [expandThreat, setExpandThreat] = useState(false);
  const [expandEnv, setExpandEnv] = useState(false);
  const [expandSupplemental, setExpandSupplemental] = useState(false);
  const [expandRisk, setExpandRisk] = useState(false);

  const handleApplyPastedVector = () => {
    const parsed = parseCvssVector(vectorInput);
    if (!parsed.ok) {
      setVectorParseError(parsed.error);
      return;
    }
    setVectorParseError(null);
    if (parsed.version === '4.0' && parsed.metrics40) {
      onChangeVersion('4.0');
      onChangeMetrics40(parsed.metrics40);
      onNotify('Parsed and loaded CVSS v4.0 vector string.');
    } else if (parsed.version === '3.1' && parsed.metrics31) {
      onChangeVersion('3.1');
      onChangeMetrics31(parsed.metrics31);
      onNotify('Parsed and loaded CVSS v3.1 vector string.');
    }
    setShowVectorPaste(false);
    setVectorInput('');
  };

  const isHighOrCritical =
    scoreResult.severity === 'Critical' || scoreResult.severity === 'High';

  const renderMetric40Row = (key: keyof Cvss40Metrics) => {
    const def = CVSS40_METRIC_DEFINITIONS.find((d) => d.key === key);
    if (!def) return null;
    const selectedOpt = def.options.find((o) => o.value === metrics40[key]);
    return (
      <div className="metric-row" key={def.key}>
        <div className="metric-header">
          <div>
            <span className="metric-name">{def.name}</span>
            <span className="metric-abbr">{def.key}</span>
          </div>
          {selectedOpt && (
            <span className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
              {selectedOpt.label}
            </span>
          )}
        </div>
        <p className="metric-desc">{def.description}</p>
        <div className="metric-options" role="radiogroup" aria-label={def.name}>
          {def.options.map((opt) => {
            const active = metrics40[key] === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="radio"
                aria-checked={active}
                title={opt.description}
                className={`metric-opt-btn ${active ? 'selected' : ''}`}
                onClick={() =>
                  onChangeMetrics40({
                    ...metrics40,
                    [key]: opt.value,
                  })
                }
              >
                {opt.label}
              </button>
            );
          })}
        </div>
        {selectedOpt && (
          <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginTop: '7px', display: 'flex', gap: '6px', alignItems: 'flex-start' }}>
            <Info size={13} style={{ flexShrink: 0, marginTop: '2px' }} />
            <span>{selectedOpt.description}</span>
          </div>
        )}
      </div>
    );
  };

  const renderMetric31Row = (key: keyof Cvss31Metrics) => {
    const def = CVSS31_METRIC_DEFINITIONS.find((d) => d.key === key);
    if (!def) return null;
    const selectedOpt = def.options.find((o) => o.value === metrics31[key]);
    return (
      <div className="metric-row" key={def.key}>
        <div className="metric-header">
          <div>
            <span className="metric-name">{def.name}</span>
            <span className="metric-abbr">{def.key}</span>
          </div>
          {selectedOpt && (
            <span className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
              {selectedOpt.label}
            </span>
          )}
        </div>
        <p className="metric-desc">{def.description}</p>
        <div className="metric-options" role="radiogroup" aria-label={def.name}>
          {def.options.map((opt) => {
            const active = metrics31[key] === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                role="radio"
                aria-checked={active}
                title={opt.description}
                className={`metric-opt-btn ${active ? 'selected' : ''}`}
                onClick={() =>
                  onChangeMetrics31({
                    ...metrics31,
                    [key]: opt.value,
                  })
                }
              >
                {opt.label}
              </button>
            );
          })}
        </div>
        {selectedOpt && (
          <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginTop: '7px', display: 'flex', gap: '6px', alignItems: 'flex-start' }}>
            <Info size={13} style={{ flexShrink: 0, marginTop: '2px' }} />
            <span>{selectedOpt.description}</span>
          </div>
        )}
      </div>
    );
  };

  return (
    <div>
      {/* Header & Version Toggle */}
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span className="pill pill-muted mono">
              {editingId ? `Editing ${editingId}` : 'New Assessment Draft'}
            </span>
            <span className="pill pill-muted mono">{scoreResult.nomenclature}</span>
          </div>
          <h1 className="page-title">CVSS Vulnerability Calculator</h1>
          <p className="page-subtitle">
            Real-time standardized scoring using official FIRST CVSS v4.0 MacroVector interpolation and CVSS v3.1 equations.
          </p>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          <div
            style={{
              display: 'inline-flex',
              padding: '3px',
              backgroundColor: 'var(--bg-card)',
              border: '1px solid var(--border-color)',
              borderRadius: '12px',
            }}
            role="group"
            aria-label="Select CVSS version"
          >
            <button
              type="button"
              className={`btn btn-sm ${cvssVersion === '4.0' ? 'btn-primary' : ''}`}
              style={{ border: 'none' }}
              onClick={() => onChangeVersion('4.0')}
            >
              CVSS v4.0 (Default)
            </button>
            <button
              type="button"
              className={`btn btn-sm ${cvssVersion === '3.1' ? 'btn-primary' : ''}`}
              style={{ border: 'none' }}
              onClick={() => onChangeVersion('3.1')}
            >
              CVSS v3.1
            </button>
          </div>

          <button type="button" className="btn" onClick={() => setShowVectorPaste((s) => !s)}>
            <Upload size={14} /> Import Vector
          </button>

          <button type="button" className="btn" onClick={onResetCalculator}>
            <RotateCcw size={14} /> Reset
          </button>
        </div>
      </div>

      {/* Paste Vector Drawer */}
      {showVectorPaste && (
        <div className="card" style={{ marginBottom: '18px' }}>
          <div className="card-header" style={{ marginBottom: '10px' }}>
            <div>
              <h2 className="card-title">Parse &amp; Load CVSS Vector String</h2>
              <p className="card-subtitle">
                Paste an official CVSS:4.0/... or CVSS:3.1/... vector string to populate the calculator automatically.
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
            <input
              type="text"
              className={`input mono ${vectorParseError ? 'input-error' : ''}`}
              style={{ flex: 1, minWidth: '260px' }}
              placeholder="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
              value={vectorInput}
              onChange={(e) => {
                setVectorInput(e.target.value);
                setVectorParseError(null);
              }}
            />
            <button type="button" className="btn btn-primary" onClick={handleApplyPastedVector}>
              Parse Vector
            </button>
          </div>
          {vectorParseError && (
            <div className="error-text" style={{ marginTop: '8px' }}>
              {vectorParseError}
            </div>
          )}
        </div>
      )}

      {/* Sample Vulnerability Scenarios Bar */}
      <div className="card" style={{ marginBottom: '18px', padding: '14px 18px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', fontWeight: 600 }}>
            <Sparkles size={15} />
            <span>Load Illustrative Sample Vulnerability:</span>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            {SAMPLE_VULNERABILITIES.map((sample) => (
              <button
                key={sample.id}
                type="button"
                className="btn btn-sm"
                title={sample.referenceLabel}
                onClick={() => onLoadSample(sample)}
              >
                {sample.category === 'Cross-Site Scripting'
                  ? 'XSS'
                  : sample.category === 'Remote Code Execution'
                  ? 'RCE'
                  : sample.category === 'Authentication & Access'
                  ? 'Auth Bypass'
                  : sample.category === 'Denial of Service'
                  ? 'DoS'
                  : sample.category === 'Injection'
                  ? 'SQL Injection'
                  : sample.category}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Main 2-column Calculator Workspace */}
      <div className="calc-layout">
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          {/* Section A: Vulnerability Information */}
          <section className="card" aria-labelledby="vuln-info-heading">
            <div className="card-header">
              <div>
                <h2 id="vuln-info-heading" className="card-title">
                  A. Vulnerability Information
                </h2>
                <p className="card-subtitle">
                  Metadata describing the assessed weakness, affected product, and assessment context
                </p>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '14px' }}>
              <div className="field-group" style={{ gridColumn: 'span 2' }}>
                <label className="field-label" htmlFor="vuln-name">
                  Vulnerability Name *
                </label>
                <input
                  id="vuln-name"
                  type="text"
                  className={`input ${validationErrors.name ? 'input-error' : ''}`}
                  placeholder="e.g., Unauthenticated SQL Injection in Search Endpoint"
                  value={vulnInfo.name}
                  onChange={(e) => onChangeVulnInfo({ ...vulnInfo, name: e.target.value })}
                />
                {validationErrors.name && <span className="error-text">{validationErrors.name}</span>}
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-cve">
                  CVE ID (optional)
                </label>
                <input
                  id="vuln-cve"
                  type="text"
                  className={`input mono ${validationErrors.cveId ? 'input-error' : ''}`}
                  placeholder="CVE-YYYY-NNNN"
                  value={vulnInfo.cveId}
                  onChange={(e) => onChangeVulnInfo({ ...vulnInfo, cveId: e.target.value })}
                />
                {validationErrors.cveId && <span className="error-text">{validationErrors.cveId}</span>}
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-category">
                  Category
                </label>
                <select
                  id="vuln-category"
                  className="select"
                  value={vulnInfo.category}
                  onChange={(e) =>
                    onChangeVulnInfo({
                      ...vulnInfo,
                      category: e.target.value as VulnerabilityCategory,
                    })
                  }
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-product">
                  Affected Product
                </label>
                <input
                  id="vuln-product"
                  type="text"
                  className="input"
                  placeholder="e.g., OpenPortal Server"
                  value={vulnInfo.affectedProduct}
                  onChange={(e) =>
                    onChangeVulnInfo({ ...vulnInfo, affectedProduct: e.target.value })
                  }
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-version">
                  Affected Version
                </label>
                <input
                  id="vuln-version"
                  type="text"
                  className="input mono"
                  placeholder="e.g., 2.4.0 – 2.4.3"
                  value={vulnInfo.affectedVersion}
                  onChange={(e) =>
                    onChangeVulnInfo({ ...vulnInfo, affectedVersion: e.target.value })
                  }
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-date">
                  Discovery Date (optional)
                </label>
                <input
                  id="vuln-date"
                  type="date"
                  className={`input ${validationErrors.discoveryDate ? 'input-error' : ''}`}
                  value={vulnInfo.discoveryDate}
                  onChange={(e) =>
                    onChangeVulnInfo({ ...vulnInfo, discoveryDate: e.target.value })
                  }
                />
                {validationErrors.discoveryDate && (
                  <span className="error-text">{validationErrors.discoveryDate}</span>
                )}
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="vuln-status">
                  Assessment Status
                </label>
                <select
                  id="vuln-status"
                  className="select"
                  value={vulnInfo.status}
                  onChange={(e) =>
                    onChangeVulnInfo({
                      ...vulnInfo,
                      status: e.target.value as AssessmentStatus,
                    })
                  }
                >
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '12px', marginTop: '14px' }}>
              <div className="field-group">
                <label className="field-label" htmlFor="vuln-desc">
                  Vulnerability Description
                </label>
                <textarea
                  id="vuln-desc"
                  rows={2}
                  className="textarea"
                  placeholder="Describe the root cause, attack path, and technical behavior..."
                  value={vulnInfo.description}
                  onChange={(e) =>
                    onChangeVulnInfo({ ...vulnInfo, description: e.target.value })
                  }
                />
              </div>
              <div className="field-group">
                <label className="field-label" htmlFor="vuln-notes">
                  Assessment Notes &amp; Metric Justifications
                </label>
                <textarea
                  id="vuln-notes"
                  rows={2}
                  className="textarea"
                  placeholder="Document rationale for metric selections (e.g., why AT:P or SC:H was chosen)..."
                  value={vulnInfo.notes}
                  onChange={(e) => onChangeVulnInfo({ ...vulnInfo, notes: e.target.value })}
                />
              </div>
            </div>
          </section>

          {/* Metrics Sections: CVSS v4.0 vs CVSS v3.1 */}
          {cvssVersion === '4.0' ? (
            <>
              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">B. Base Metrics — Exploitability (CVSS v4.0)</h2>
                    <p className="card-subtitle">Intrinsic access, complexity, requirements, privileges, and user interaction</p>
                  </div>
                  <span className="pill pill-muted">Required</span>
                </div>
                {(['AV', 'AC', 'AT', 'PR', 'UI'] as const).map(renderMetric40Row)}
              </section>

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">B. Base Metrics — Vulnerable &amp; Subsequent System Impact</h2>
                    <p className="card-subtitle">CIA impact separated cleanly between the vulnerable target and downstream systems</p>
                  </div>
                  <span className="pill pill-muted">Required</span>
                </div>
                {(['VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const).map(renderMetric40Row)}
              </section>

              {/* C. Threat Metrics */}
              <section className="card">
                <button
                  type="button"
                  onClick={() => setExpandThreat((x) => !x)}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                >
                  <div>
                    <h2 className="card-title">C. Threat Metrics (Exploit Maturity)</h2>
                    <p className="card-subtitle">
                      Current value: <span className="mono">E:{metrics40.E}</span> — adjusts Base score to CVSS-BT
                    </p>
                  </div>
                  {expandThreat ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                </button>
                {expandThreat && <div style={{ marginTop: '12px' }}>{renderMetric40Row('E')}</div>}
              </section>

              {/* D. Environmental Metrics */}
              <section className="card">
                <button
                  type="button"
                  onClick={() => setExpandEnv((x) => !x)}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                >
                  <div>
                    <h2 className="card-title">D. Environmental Metrics (Security Requirements &amp; Modified Base)</h2>
                    <p className="card-subtitle">
                      Tailor CR/IR/AR and override Base metrics for local compensating controls
                    </p>
                  </div>
                  {expandEnv ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                </button>
                {expandEnv && (
                  <div style={{ marginTop: '14px' }}>
                    {(
                      [
                        'CR',
                        'IR',
                        'AR',
                        'MAV',
                        'MAC',
                        'MAT',
                        'MPR',
                        'MUI',
                        'MVC',
                        'MVI',
                        'MVA',
                        'MSC',
                        'MSI',
                        'MSA',
                      ] as const
                    ).map(renderMetric40Row)}
                  </div>
                )}
              </section>

              {/* E. Supplemental Metrics */}
              <section className="card">
                <button
                  type="button"
                  onClick={() => setExpandSupplemental((x) => !x)}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                >
                  <div>
                    <h2 className="card-title">E. Supplemental Metrics (Non-Scoring Context)</h2>
                    <p className="card-subtitle">
                      Safety, Automatable, Recovery, Value Density, Response Effort &amp; Provider Urgency — never alters score
                    </p>
                  </div>
                  {expandSupplemental ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                </button>
                {expandSupplemental && (
                  <div style={{ marginTop: '14px' }}>
                    {(['S', 'AU', 'R', 'V', 'RE', 'U'] as const).map(renderMetric40Row)}
                  </div>
                )}
              </section>
            </>
          ) : (
            <>
              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Base Metrics — Exploitability (CVSS v3.1)</h2>
                    <p className="card-subtitle">Attack Vector, Complexity, Privileges Required, and User Interaction</p>
                  </div>
                  <span className="pill pill-muted">Required</span>
                </div>
                {(['AV', 'AC', 'PR', 'UI'] as const).map(renderMetric31Row)}
              </section>

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Base Metrics — Scope &amp; CIA Impact (CVSS v3.1)</h2>
                    <p className="card-subtitle">Security boundary scope and confidentiality, integrity, and availability impact</p>
                  </div>
                  <span className="pill pill-muted">Required</span>
                </div>
                {(['S', 'C', 'I', 'A'] as const).map(renderMetric31Row)}
              </section>

              <section className="card">
                <button
                  type="button"
                  onClick={() => setExpandThreat((x) => !x)}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                >
                  <div>
                    <h2 className="card-title">Temporal Metrics (CVSS v3.1)</h2>
                    <p className="card-subtitle">
                      Exploit Code Maturity (E), Remediation Level (RL), and Report Confidence (RC)
                    </p>
                  </div>
                  {expandThreat ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                </button>
                {expandThreat && (
                  <div style={{ marginTop: '14px' }}>
                    {(['E', 'RL', 'RC'] as const).map(renderMetric31Row)}
                  </div>
                )}
              </section>

              <section className="card">
                <button
                  type="button"
                  onClick={() => setExpandEnv((x) => !x)}
                  style={{
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    textAlign: 'left',
                  }}
                >
                  <div>
                    <h2 className="card-title">Environmental Metrics (CVSS v3.1)</h2>
                    <p className="card-subtitle">
                      Security Requirements (CR, IR, AR) and Modified Base Metrics
                    </p>
                  </div>
                  {expandEnv ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
                </button>
                {expandEnv && (
                  <div style={{ marginTop: '14px' }}>
                    {(['CR', 'IR', 'AR', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA'] as const).map(
                      renderMetric31Row
                    )}
                  </div>
                )}
              </section>
            </>
          )}

          {/* Organizational Risk Assessment (Supplementary) */}
          <section className="card">
            <button
              type="button"
              onClick={() => setExpandRisk((x) => !x)}
              style={{
                width: '100%',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                background: 'none',
                border: 'none',
                padding: 0,
                cursor: 'pointer',
                textAlign: 'left',
              }}
            >
              <div>
                <h2 className="card-title">Organizational Risk Context (Supplementary — Separate from CVSS)</h2>
                <p className="card-subtitle">
                  Asset criticality, business impact, and exposure context (never mixed into the CVSS score)
                </p>
              </div>
              {expandRisk ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
            </button>

            {expandRisk && (
              <div style={{ marginTop: '16px', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '12px' }}>
                <div className="field-group">
                  <label className="field-label" htmlFor="risk-asset">Asset Criticality</label>
                  <select
                    id="risk-asset"
                    className="select"
                    value={riskContext.assetCriticality}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        assetCriticality: e.target.value as OrganizationalRiskContext['assetCriticality'],
                      })
                    }
                  >
                    <option value="Not Assessed">Not Assessed</option>
                    <option value="Low">Low</option>
                    <option value="Medium">Medium</option>
                    <option value="High">High</option>
                    <option value="Mission Critical">Mission Critical</option>
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="risk-business">Business Impact</label>
                  <select
                    id="risk-business"
                    className="select"
                    value={riskContext.businessImpact}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        businessImpact: e.target.value as OrganizationalRiskContext['businessImpact'],
                      })
                    }
                  >
                    <option value="Not Assessed">Not Assessed</option>
                    <option value="Minimal">Minimal</option>
                    <option value="Moderate">Moderate</option>
                    <option value="Significant">Significant</option>
                    <option value="Severe">Severe</option>
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="risk-exposure">Internet Exposure</label>
                  <select
                    id="risk-exposure"
                    className="select"
                    value={riskContext.internetExposure}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        internetExposure: e.target.value as OrganizationalRiskContext['internetExposure'],
                      })
                    }
                  >
                    <option value="Not Assessed">Not Assessed</option>
                    <option value="Internal Only">Internal Only</option>
                    <option value="VPN / Partner">VPN / Partner</option>
                    <option value="Internet-Facing">Internet-Facing</option>
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="risk-exploit">Exploit Code Availability</label>
                  <select
                    id="risk-exploit"
                    className="select"
                    value={riskContext.exploitCodeAvailability}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        exploitCodeAvailability: e.target.value as OrganizationalRiskContext['exploitCodeAvailability'],
                      })
                    }
                  >
                    <option value="Not Assessed">Not Assessed</option>
                    <option value="None Known">None Known</option>
                    <option value="PoC Available">PoC Available</option>
                    <option value="Weaponized / Public">Weaponized / Public</option>
                  </select>
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="risk-active">Active Exploitation Status</label>
                  <select
                    id="risk-active"
                    className="select"
                    value={riskContext.activeExploitationStatus}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        activeExploitationStatus: e.target.value as OrganizationalRiskContext['activeExploitationStatus'],
                      })
                    }
                  >
                    <option value="Not Assessed">Not Assessed</option>
                    <option value="No Known Exploitation">No Known Exploitation</option>
                    <option value="Targeted / Observed">Targeted / Observed</option>
                    <option value="Widespread / CISA KEV">Widespread / CISA KEV</option>
                  </select>
                </div>

                <div className="field-group" style={{ gridColumn: '1 / -1' }}>
                  <label className="field-label" htmlFor="risk-controls">Existing Security Controls</label>
                  <input
                    id="risk-controls"
                    type="text"
                    className="input"
                    placeholder="e.g., WAF active, network ACLs, MFA enforced..."
                    value={riskContext.existingSecurityControls}
                    onChange={(e) =>
                      onChangeRiskContext({
                        ...riskContext,
                        existingSecurityControls: e.target.value,
                      })
                    }
                  />
                </div>
              </div>
            )}
          </section>
        </div>

        {/* Sticky Right Result Panel */}
        <aside className="calc-sticky" aria-label="Calculated CVSS Score Result">
          <div className={`card ${isHighOrCritical ? 'card-coral' : 'card-teal'}`}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
              <span className="mono" style={{ fontSize: '11px', fontWeight: 600, letterSpacing: '0.07em', textTransform: 'uppercase' }}>
                CVSS SCORE
              </span>
              <SeverityBadge severity={scoreResult.severity} />
            </div>

            <div style={{ display: 'flex', alignItems: 'baseline', gap: '8px', marginBottom: '14px' }}>
              <span className="mono" style={{ fontSize: '48px', fontWeight: 600, lineHeight: 1 }}>
                {scoreResult.score.toFixed(1)}
              </span>
              <span className="mono" style={{ fontSize: '16px', opacity: 0.72 }}>
                / 10
              </span>
            </div>

            <ScoreScaleBar score={scoreResult.score} severity={scoreResult.severity} invertedOnPanel />

            <div
              style={{
                marginTop: '16px',
                paddingTop: '14px',
                borderTop: '1px solid rgba(41, 42, 36, 0.14)',
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: '10px',
                fontSize: '12px',
              }}
            >
              <div>
                <div style={{ opacity: 0.72, fontSize: '11px' }}>Standard</div>
                <div className="mono" style={{ fontWeight: 600 }}>CVSS v{scoreResult.version}</div>
              </div>
              <div>
                <div style={{ opacity: 0.72, fontSize: '11px' }}>Nomenclature</div>
                <div className="mono" style={{ fontWeight: 600 }}>{scoreResult.nomenclature}</div>
              </div>
              <div>
                <div style={{ opacity: 0.72, fontSize: '11px' }}>Base Score</div>
                <div className="mono" style={{ fontWeight: 600 }}>{scoreResult.baseScore.toFixed(1)}</div>
              </div>
              <div>
                <div style={{ opacity: 0.72, fontSize: '11px' }}>
                  {scoreResult.version === '4.0' ? 'MacroVector' : 'Status'}
                </div>
                <div className="mono" style={{ fontWeight: 600 }}>
                  {scoreResult.version === '4.0' ? scoreResult.macroVector : vulnInfo.status}
                </div>
              </div>
            </div>

            {scoreResult.version === '3.1' && (
              <div
                className="mono"
                style={{
                  marginTop: '10px',
                  paddingTop: '10px',
                  borderTop: '1px solid rgba(41, 42, 36, 0.12)',
                  fontSize: '11.5px',
                  display: 'flex',
                  justifyContent: 'space-between',
                }}
              >
                <span>Temp: {scoreResult.temporalScore?.toFixed(1)}</span>
                <span>Env: {scoreResult.environmentalScore?.toFixed(1)}</span>
                <span>ISS: {scoreResult.impactSubScore?.toFixed(1)}</span>
              </div>
            )}
          </div>

          {/* Vector & Actions Card */}
          <div className="card">
            <div style={{ fontSize: '12px', fontWeight: 600, marginBottom: '6px' }}>
              {vulnInfo.name.trim() || 'Untitled Vulnerability Assessment'}
            </div>
            <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', marginBottom: '12px' }}>
              Metric groups considered: {scoreResult.metricGroupsConsidered.join(' · ')}
            </div>

            <div
              className="mono"
              style={{
                fontSize: '11.5px',
                padding: '10px 12px',
                borderRadius: '10px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-color)',
                wordBreak: 'break-all',
                marginBottom: '12px',
              }}
            >
              {scoreResult.vectorString}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
              <button
                type="button"
                className="btn"
                onClick={() => onCopyVector(scoreResult.vectorString)}
              >
                <Copy size={14} /> Copy Vector
              </button>
              <button type="button" className="btn btn-primary" onClick={onSaveAssessment}>
                <Save size={14} /> {editingId ? 'Update' : 'Save'}
              </button>
              <button type="button" className="btn" onClick={() => onNavigate('analysis')}>
                <FileSearch size={14} /> Analysis
              </button>
              <button type="button" className="btn" onClick={() => onNavigate('reports')}>
                <FileText size={14} /> Report
              </button>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
};
