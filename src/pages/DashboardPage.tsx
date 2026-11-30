import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Calculator,
  FileText,
  FolderOpen,
  Layers,
  Plus,
  Sparkles,
} from 'lucide-react';
import {
  AssessmentRecord,
  AssessmentStatus,
  CvssVersion,
  NavigationTab,
  SeverityRating,
} from '../types/cvss';
import { SeverityBadge } from '../components/SeverityBadge';

interface DashboardPageProps {
  assessments: AssessmentRecord[];
  activeVersion: CvssVersion;
  onStartNewAssessment: () => void;
  onNavigate: (tab: NavigationTab) => void;
  onOpenAssessment: (record: AssessmentRecord, targetTab?: NavigationTab) => void;
  onLoadSampleLibraryToHistory: () => void;
}

const SEVERITY_ORDER: SeverityRating[] = ['Critical', 'High', 'Medium', 'Low', 'None'];
const SEVERITY_COLORS: Record<SeverityRating, string> = {
  Critical: '#C86D58',
  High: '#D68A4C',
  Medium: '#D9C77D',
  Low: '#83A98A',
  None: '#9E9D93',
};

const STATUS_ORDER: AssessmentStatus[] = ['Open', 'In Review', 'Mitigated', 'Accepted'];
const STATUS_COLORS: Record<AssessmentStatus, string> = {
  Open: '#D99581',
  'In Review': '#D9C77D',
  Mitigated: '#83A98A',
  Accepted: '#65B5B5',
};

export const DashboardPage: React.FC<DashboardPageProps> = ({
  assessments,
  activeVersion,
  onStartNewAssessment,
  onNavigate,
  onOpenAssessment,
  onLoadSampleLibraryToHistory,
}) => {
  const [versionFilter, setVersionFilter] = useState<'all' | CvssVersion>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityRating>('all');

  const filtered = useMemo(() => {
    return assessments.filter((item) => {
      if (versionFilter !== 'all' && item.cvssVersion !== versionFilter) return false;
      if (severityFilter !== 'all' && item.result.severity !== severityFilter) return false;
      return true;
    });
  }, [assessments, versionFilter, severityFilter]);

  const stats = useMemo(() => {
    const counts: Record<SeverityRating, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      None: 0,
    };
    const statuses: Record<AssessmentStatus, number> = {
      Open: 0,
      'In Review': 0,
      Mitigated: 0,
      Accepted: 0,
    };
    const categories = new Map<string, number>();

    let scoreSum = 0;
    let v40Count = 0;
    let v31Count = 0;

    for (const r of filtered) {
      counts[r.result.severity] += 1;
      statuses[r.vulnerabilityInfo.status] = (statuses[r.vulnerabilityInfo.status] || 0) + 1;
      const cat = r.vulnerabilityInfo.category || 'Other';
      categories.set(cat, (categories.get(cat) ?? 0) + 1);
      scoreSum += r.result.score;
      if (r.cvssVersion === '4.0') v40Count += 1;
      else v31Count += 1;
    }

    const categoryRows = Array.from(categories.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);

    // Group assessments by date (YYYY-MM-DD) for trend chart
    const byDate = new Map<string, { date: string; count: number; avgScore: number; totalScore: number }>();
    const sortedAsc = [...filtered].sort(
      (a, b) => new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime()
    );
    for (const r of sortedAsc) {
      const dateKey = new Date(r.updatedAt).toISOString().slice(0, 10);
      const prev = byDate.get(dateKey) ?? { date: dateKey, count: 0, avgScore: 0, totalScore: 0 };
      prev.count += 1;
      prev.totalScore += r.result.score;
      prev.avgScore = Math.round((prev.totalScore / prev.count) * 10) / 10;
      byDate.set(dateKey, prev);
    }

    return {
      total: filtered.length,
      avgScore: filtered.length > 0 ? scoreSum / filtered.length : 0,
      v40Count,
      v31Count,
      counts,
      statuses,
      categoryRows,
      trendPoints: Array.from(byDate.values()).slice(-10),
    };
  }, [filtered]);

  const recentAssessments = useMemo(() => {
    return [...filtered]
      .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime())
      .slice(0, 5);
  }, [filtered]);

  // SVG Donut calculation
  const donutSegments = useMemo(() => {
    if (stats.total === 0) return [];
    const radius = 52;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;
    return SEVERITY_ORDER.filter((s) => stats.counts[s] > 0).map((sev) => {
      const fraction = stats.counts[sev] / stats.total;
      const dash = fraction * circumference;
      const seg = {
        severity: sev,
        count: stats.counts[sev],
        color: SEVERITY_COLORS[sev],
        dashArray: `${dash} ${circumference - dash}`,
        dashOffset: -offset,
      };
      offset += dash;
      return seg;
    });
  }, [stats]);

  const maxCategoryCount = useMemo(
    () => Math.max(1, ...stats.categoryRows.map((c) => c.count)),
    [stats.categoryRows]
  );

  return (
    <div>
      {/* Page Header */}
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
            <span className="pill pill-muted mono">CVSS v{activeVersion} Default</span>
            <span className="pill pill-muted">Experiment 1 · VAPT</span>
          </div>
          <h1 className="page-title">Vulnerability Overview</h1>
          <p className="page-subtitle">
            Standardized CVSS v4.0 &amp; v3.1 assessment metrics computed directly from saved records.
          </p>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          <select
            aria-label="Filter by CVSS version"
            className="select"
            style={{ width: 'auto', minWidth: '132px' }}
            value={versionFilter}
            onChange={(e) => setVersionFilter(e.target.value as 'all' | CvssVersion)}
          >
            <option value="all">All Versions</option>
            <option value="4.0">CVSS v4.0</option>
            <option value="3.1">CVSS v3.1</option>
          </select>

          <select
            aria-label="Filter by severity"
            className="select"
            style={{ width: 'auto', minWidth: '132px' }}
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityRating)}
          >
            <option value="all">All Severities</option>
            {SEVERITY_ORDER.map((sev) => (
              <option key={sev} value={sev}>
                {sev}
              </option>
            ))}
          </select>

          <button type="button" className="btn btn-primary" onClick={onStartNewAssessment}>
            <Plus size={15} />
            New Assessment
          </button>
        </div>
      </div>

      {/* Empty State Banner when 0 saved assessments exist */}
      {assessments.length === 0 && (
        <div
          className="card"
          style={{
            marginBottom: '20px',
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '16px',
            backgroundColor: 'var(--bg-card)',
          }}
        >
          <div style={{ maxWidth: '640px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, marginBottom: '4px' }}>
              <Sparkles size={16} />
              <span>Clean Laboratory Workspace — No Stored Assessments Yet</span>
            </div>
            <p style={{ margin: 0, fontSize: '13px', color: 'var(--text-secondary)' }}>
              All dashboard KPIs and charts reflect real assessments stored in browser LocalStorage. Start a fresh CVSS assessment or load the 6 illustrative sample vulnerabilities (SQLi, XSS, RCE, Auth Bypass, DoS, Path Traversal) into history.
            </p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            <button type="button" className="btn btn-teal" onClick={onStartNewAssessment}>
              <Calculator size={15} />
              Open Calculator
            </button>
            <button type="button" className="btn" onClick={onLoadSampleLibraryToHistory}>
              Load 6 Sample Assessments
            </button>
          </div>
        </div>
      )}

      {/* Top Row: Teal Card + Coral Card + Status Card */}
      <div className="dashboard-top-grid">
        {/* 1. Total Assessments — Teal */}
        <div className="card card-teal col-3" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', minHeight: '162px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: '12.5px', fontWeight: 600, opacity: 0.86 }}>Total Assessments</span>
            <span className="mono" style={{ fontSize: '11px', opacity: 0.78 }}>
              AVG {stats.avgScore.toFixed(1)}
            </span>
          </div>
          <div className="serif-heading" style={{ fontSize: '46px', lineHeight: 1.05, color: 'inherit', margin: '10px 0 6px' }}>
            {stats.total}
          </div>
          <div className="mono" style={{ fontSize: '11.5px', opacity: 0.82, display: 'flex', gap: '12px' }}>
            <span>v4.0: {stats.v40Count}</span>
            <span>v3.1: {stats.v31Count}</span>
          </div>
        </div>

        {/* 2. Critical Findings — Coral */}
        <div className="card card-coral col-3" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', minHeight: '162px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: '12.5px', fontWeight: 600, opacity: 0.86 }}>Critical Findings</span>
            <span className="mono" style={{ fontSize: '11px', opacity: 0.78 }}>
              9.0 – 10.0
            </span>
          </div>
          <div className="serif-heading" style={{ fontSize: '46px', lineHeight: 1.05, color: 'inherit', margin: '10px 0 6px' }}>
            {stats.counts.Critical}
          </div>
          <div className="mono" style={{ fontSize: '11.5px', opacity: 0.85, display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
            <span>High: {stats.counts.High}</span>
            <span>Med: {stats.counts.Medium}</span>
            <span>Low: {stats.counts.Low}</span>
          </div>
        </div>

        {/* 4. Vulnerability Status — Cream */}
        <div className="card col-6" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', minHeight: '162px' }}>
          <div className="card-header" style={{ marginBottom: '10px' }}>
            <div>
              <h2 className="card-title">Vulnerability Status</h2>
              <p className="card-subtitle">Remediation lifecycle across stored assessments</p>
            </div>
            <span className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              {stats.total} records
            </span>
          </div>

          {stats.total === 0 ? (
            <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)', padding: '14px 0' }}>
              No status records available yet.
            </div>
          ) : (
            <div>
              <div
                style={{
                  height: '12px',
                  borderRadius: '999px',
                  overflow: 'hidden',
                  display: 'flex',
                  backgroundColor: 'var(--bg-inset)',
                  marginBottom: '14px',
                }}
              >
                {STATUS_ORDER.map((status) => {
                  const pct = (stats.statuses[status] / stats.total) * 100;
                  if (pct <= 0) return null;
                  return (
                    <div
                      key={status}
                      title={`${status}: ${stats.statuses[status]}`}
                      style={{
                        width: `${pct}%`,
                        backgroundColor: STATUS_COLORS[status],
                      }}
                    />
                  );
                })}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: '10px' }}>
                {STATUS_ORDER.map((status) => (
                  <div key={status} style={{ display: 'flex', alignItems: 'center', gap: '7px' }}>
                    <span
                      style={{
                        width: '9px',
                        height: '9px',
                        borderRadius: '50%',
                        backgroundColor: STATUS_COLORS[status],
                        flexShrink: 0,
                      }}
                    />
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {status}
                      </div>
                      <div className="mono" style={{ fontSize: '14px', fontWeight: 600 }}>
                        {stats.statuses[status]}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* 3. Recent Vulnerabilities — Cream */}
        <div className="card col-7">
          <div className="card-header">
            <div>
              <h2 className="card-title">Recent Vulnerabilities</h2>
              <p className="card-subtitle">Latest scored records from assessment history</p>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('history')}>
              View All <ArrowRight size={13} />
            </button>
          </div>

          {recentAssessments.length === 0 ? (
            <div style={{ padding: '28px 0', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px' }}>
              No assessments saved yet. Calculate a vulnerability score and save it to populate this table.
            </div>
          ) : (
            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Vulnerability</th>
                    <th>CVE</th>
                    <th>Std</th>
                    <th>Severity</th>
                    <th>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {recentAssessments.map((item) => (
                    <tr
                      key={item.id}
                      onClick={() => onOpenAssessment(item, 'analysis')}
                      style={{ cursor: 'pointer' }}
                    >
                      <td>
                        <div style={{ fontWeight: 500 }}>{item.vulnerabilityInfo.name}</div>
                        <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                          {item.vulnerabilityInfo.affectedProduct || item.vulnerabilityInfo.category}
                        </div>
                      </td>
                      <td className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        {item.vulnerabilityInfo.cveId || '—'}
                      </td>
                      <td className="mono" style={{ fontSize: '12px' }}>
                        v{item.cvssVersion}
                      </td>
                      <td>
                        <SeverityBadge severity={item.result.severity} score={item.result.score} />
                      </td>
                      <td className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                        {new Date(item.updatedAt).toLocaleDateString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* 5. Severity Distribution — Cream */}
        <div className="card col-5">
          <div className="card-header">
            <div>
              <h2 className="card-title">Severity Distribution</h2>
              <p className="card-subtitle">Standardized qualitative bands (0.0 – 10.0)</p>
            </div>
          </div>

          {stats.total === 0 ? (
            <div style={{ padding: '28px 0', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px' }}>
              Chart will appear once assessments are saved.
            </div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: '22px', flexWrap: 'wrap' }}>
              <svg width="136" height="136" viewBox="0 0 136 136" role="img" aria-label="Severity distribution chart">
                <circle
                  cx="68"
                  cy="68"
                  r="52"
                  fill="none"
                  stroke="var(--bg-inset)"
                  strokeWidth="16"
                />
                <g transform="rotate(-90 68 68)">
                  {donutSegments.map((seg) => (
                    <circle
                      key={seg.severity}
                      cx="68"
                      cy="68"
                      r="52"
                      fill="none"
                      stroke={seg.color}
                      strokeWidth="16"
                      strokeDasharray={seg.dashArray}
                      strokeDashoffset={seg.dashOffset}
                    />
                  ))}
                </g>
                <text
                  x="68"
                  y="66"
                  textAnchor="middle"
                  style={{ fontFamily: 'var(--font-serif)', fontSize: '24px', fill: 'var(--text-primary)' }}
                >
                  {stats.total}
                </text>
                <text
                  x="68"
                  y="83"
                  textAnchor="middle"
                  style={{ fontSize: '10px', fill: 'var(--text-secondary)', letterSpacing: '0.06em' }}
                >
                  TOTAL
                </text>
              </svg>

              <div style={{ flex: 1, minWidth: '160px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {SEVERITY_ORDER.map((sev) => {
                  const count = stats.counts[sev];
                  const pct = stats.total > 0 ? Math.round((count / stats.total) * 100) : 0;
                  return (
                    <div key={sev} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '12.5px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span
                          style={{
                            width: '10px',
                            height: '10px',
                            borderRadius: '3px',
                            backgroundColor: SEVERITY_COLORS[sev],
                          }}
                        />
                        <span>{sev}</span>
                      </div>
                      <span className="mono" style={{ color: 'var(--text-secondary)', fontSize: '12px' }}>
                        {count} ({pct}%)
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* 6. Vulnerabilities by Category — Cream */}
        <div className="card col-6">
          <div className="card-header">
            <div>
              <h2 className="card-title">Vulnerabilities by Category</h2>
              <p className="card-subtitle">Taxonomy breakdown across assessed findings</p>
            </div>
            <Layers size={16} style={{ color: 'var(--text-secondary)' }} />
          </div>

          {stats.categoryRows.length === 0 ? (
            <div style={{ padding: '24px 0', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px' }}>
              No categorized vulnerabilities recorded yet.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '11px' }}>
              {stats.categoryRows.map((cat, idx) => {
                const barColors = ['#65B5B5', '#D99581', '#83A98A', '#D9A6B7', '#D9C77D'];
                const color = barColors[idx % barColors.length];
                const widthPct = (cat.count / maxCategoryCount) * 100;
                return (
                  <div key={cat.name}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12.5px', marginBottom: '4px' }}>
                      <span>{cat.name}</span>
                      <span className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                        {cat.count}
                      </span>
                    </div>
                    <div style={{ height: '7px', borderRadius: '999px', backgroundColor: 'var(--bg-inset)', overflow: 'hidden' }}>
                      <div style={{ width: `${widthPct}%`, height: '100%', backgroundColor: color, borderRadius: '999px' }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* 7. Assessment Trends — Cream */}
        <div className="card col-6">
          <div className="card-header">
            <div>
              <h2 className="card-title">Assessment Trends</h2>
              <p className="card-subtitle">Average CVSS score &amp; volume by assessment date</p>
            </div>
          </div>

          {stats.trendPoints.length === 0 ? (
            <div style={{ padding: '24px 0', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '13px' }}>
              Trend data populates automatically as assessments are recorded.
            </div>
          ) : (
            <div>
              <svg width="100%" height="126" viewBox="0 0 420 126" preserveAspectRatio="none" role="img" aria-label="Assessment score trend">
                {[2.5, 5.0, 7.5, 10.0].map((tick) => {
                  const y = 104 - (tick / 10) * 88;
                  return (
                    <line
                      key={tick}
                      x1="0"
                      y1={y}
                      x2="420"
                      y2={y}
                      stroke="var(--border-color)"
                      strokeDasharray="3 3"
                    />
                  );
                })}
                {stats.trendPoints.map((pt, i) => {
                  const barSlot = 420 / Math.max(stats.trendPoints.length, 1);
                  const barWidth = Math.min(34, barSlot * 0.52);
                  const x = i * barSlot + (barSlot - barWidth) / 2;
                  const h = Math.max(6, (pt.avgScore / 10) * 88);
                  const y = 104 - h;
                  const fill =
                    pt.avgScore >= 9
                      ? '#C86D58'
                      : pt.avgScore >= 7
                      ? '#D68A4C'
                      : pt.avgScore >= 4
                      ? '#D9C77D'
                      : '#83A98A';
                  return (
                    <g key={pt.date}>
                      <rect x={x} y={y} width={barWidth} height={h} rx="6" fill={fill} opacity="0.88" />
                      <text
                        x={x + barWidth / 2}
                        y={y - 5}
                        textAnchor="middle"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '10px', fill: 'var(--text-secondary)' }}
                      >
                        {pt.avgScore.toFixed(1)}
                      </text>
                      <text
                        x={x + barWidth / 2}
                        y="120"
                        textAnchor="middle"
                        style={{ fontFamily: 'var(--font-mono)', fontSize: '9.5px', fill: 'var(--text-secondary)' }}
                      >
                        {pt.date.slice(5)}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          )}
        </div>
      </div>

      {/* Quick Actions Strip */}
      <div className="card" style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
        <div>
          <div style={{ fontWeight: 600, fontSize: '13.5px' }}>Quick Actions</div>
          <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
            Navigate directly to scoring, saved records, or printable laboratory reports.
          </div>
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          <button type="button" className="btn btn-primary" onClick={onStartNewAssessment}>
            <Plus size={14} /> Start New Assessment
          </button>
          <button type="button" className="btn" onClick={() => onNavigate('calculator')}>
            <Calculator size={14} /> Open CVSS Calculator
          </button>
          <button type="button" className="btn" onClick={() => onNavigate('history')}>
            <FolderOpen size={14} /> View Previous Assessments
          </button>
          <button type="button" className="btn" onClick={() => onNavigate('reports')}>
            <FileText size={14} /> Generate Report
          </button>
        </div>
      </div>
    </div>
  );
};
