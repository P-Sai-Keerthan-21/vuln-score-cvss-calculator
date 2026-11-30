import React, { useMemo, useState } from 'react';
import {
  Download,
  Eye,
  FileText,
  Search,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import {
  AssessmentRecord,
  CvssVersion,
  NavigationTab,
  SeverityRating,
} from '../types/cvss';
import { SeverityBadge } from '../components/SeverityBadge';
import { exportAssessmentJson } from '../utils/reportGenerator';

interface HistoryPageProps {
  assessments: AssessmentRecord[];
  onLoadIntoCalculator: (record: AssessmentRecord) => void;
  onOpenReport: (record: AssessmentRecord) => void;
  onDeleteAssessment: (id: string) => void;
  onNavigate: (tab: NavigationTab) => void;
}

export const HistoryPage: React.FC<HistoryPageProps> = ({
  assessments,
  onLoadIntoCalculator,
  onOpenReport,
  onDeleteAssessment,
  onNavigate,
}) => {
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<'all' | SeverityRating>('all');
  const [verFilter, setVerFilter] = useState<'all' | CvssVersion>('all');
  const [sortBy, setSortBy] = useState<'date-desc' | 'date-asc' | 'score-desc' | 'score-asc'>('date-desc');
  const [detailRecord, setDetailRecord] = useState<AssessmentRecord | null>(null);
  const [confirmDeleteRecord, setConfirmDeleteRecord] = useState<AssessmentRecord | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assessments
      .filter((r) => {
        if (sevFilter !== 'all' && r.result.severity !== sevFilter) return false;
        if (verFilter !== 'all' && r.cvssVersion !== verFilter) return false;
        if (!q) return true;
        return (
          r.id.toLowerCase().includes(q) ||
          r.vulnerabilityInfo.name.toLowerCase().includes(q) ||
          r.vulnerabilityInfo.cveId.toLowerCase().includes(q) ||
          r.vulnerabilityInfo.affectedProduct.toLowerCase().includes(q) ||
          r.result.vectorString.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === 'date-desc') {
          return new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime();
        }
        if (sortBy === 'date-asc') {
          return new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime();
        }
        if (sortBy === 'score-desc') {
          return b.result.score - a.result.score;
        }
        return a.result.score - b.result.score;
      });
  }, [assessments, search, sevFilter, verFilter, sortBy]);

  return (
    <div>
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span className="pill pill-muted mono">{assessments.length} Stored Records</span>
          </div>
          <h1 className="page-title">Assessment History</h1>
          <p className="page-subtitle">
            Search, filter, inspect, export, and manage persisted vulnerability assessments in LocalStorage.
          </p>
        </div>

        <button type="button" className="btn btn-primary" onClick={() => onNavigate('calculator')}>
          Open Calculator
        </button>
      </div>

      {/* Filters Toolbar */}
      <div className="card" style={{ marginBottom: '18px', padding: '14px 18px' }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(200px, 2fr) repeat(3, minmax(130px, 1fr))', gap: '10px' }}>
          <div style={{ position: 'relative' }}>
            <Search
              size={15}
              style={{
                position: 'absolute',
                left: '11px',
                top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--text-secondary)',
              }}
            />
            <input
              type="text"
              aria-label="Search assessments"
              className="input"
              style={{ paddingLeft: '33px' }}
              placeholder="Search name, CVE, product, or vector..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <select
            aria-label="Filter by severity"
            className="select"
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value as 'all' | SeverityRating)}
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="None">None</option>
          </select>

          <select
            aria-label="Filter by CVSS version"
            className="select"
            value={verFilter}
            onChange={(e) => setVerFilter(e.target.value as 'all' | CvssVersion)}
          >
            <option value="all">All Versions</option>
            <option value="4.0">CVSS v4.0</option>
            <option value="3.1">CVSS v3.1</option>
          </select>

          <select
            aria-label="Sort assessments"
            className="select"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
          >
            <option value="date-desc">Newest First</option>
            <option value="date-asc">Oldest First</option>
            <option value="score-desc">Highest Score</option>
            <option value="score-asc">Lowest Score</option>
          </select>
        </div>
      </div>

      {/* Records Table */}
      <div className="card">
        {assessments.length === 0 ? (
          <div style={{ padding: '42px 16px', textAlign: 'center', color: 'var(--text-secondary)' }}>
            <p style={{ margin: '0 0 12px', fontSize: '14px' }}>
              No vulnerability assessments have been saved yet.
            </p>
            <button type="button" className="btn btn-teal" onClick={() => onNavigate('calculator')}>
              Create Your First Assessment
            </button>
          </div>
        ) : filtered.length === 0 ? (
          <div style={{ padding: '36px 16px', textAlign: 'center', color: 'var(--text-secondary)' }}>
            No assessments match the active search or filter criteria.
          </div>
        ) : (
          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Vulnerability</th>
                  <th>CVE ID</th>
                  <th>Version</th>
                  <th>Score &amp; Severity</th>
                  <th>Vector String</th>
                  <th>Date</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => (
                  <tr key={item.id}>
                    <td className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                      {item.id}
                    </td>
                    <td>
                      <div style={{ fontWeight: 500 }}>{item.vulnerabilityInfo.name}</div>
                      <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                        {item.vulnerabilityInfo.affectedProduct || item.vulnerabilityInfo.category}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: '12px' }}>
                      {item.vulnerabilityInfo.cveId || '—'}
                    </td>
                    <td className="mono" style={{ fontSize: '12px' }}>
                      v{item.cvssVersion}
                    </td>
                    <td>
                      <SeverityBadge severity={item.result.severity} score={item.result.score} />
                    </td>
                    <td
                      className="mono"
                      style={{
                        fontSize: '11px',
                        color: 'var(--text-secondary)',
                        maxWidth: '240px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={item.result.vectorString}
                    >
                      {item.result.vectorString}
                    </td>
                    <td className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                      {new Date(item.updatedAt).toLocaleDateString()}
                    </td>
                    <td>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '6px' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="Inspect details"
                          onClick={() => setDetailRecord(item)}
                        >
                          <Eye size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="Load into Calculator"
                          onClick={() => onLoadIntoCalculator(item)}
                        >
                          <SlidersHorizontal size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="View Report"
                          onClick={() => onOpenReport(item)}
                        >
                          <FileText size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="Export JSON"
                          onClick={() => exportAssessmentJson(item)}
                        >
                          <Download size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          title="Delete record"
                          onClick={() => setConfirmDeleteRecord(item)}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Details Modal */}
      {detailRecord && (
        <div className="modal-backdrop" onClick={() => setDetailRecord(null)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Assessment Details">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px', marginBottom: '14px' }}>
              <div>
                <div className="mono" style={{ fontSize: '11.5px', color: 'var(--text-secondary)' }}>
                  {detailRecord.id} · CVSS v{detailRecord.cvssVersion}
                </div>
                <h2 style={{ margin: '4px 0 0', fontSize: '18px' }}>
                  {detailRecord.vulnerabilityInfo.name}
                </h2>
              </div>
              <SeverityBadge severity={detailRecord.result.severity} score={detailRecord.result.score} />
            </div>

            <div className="mono" style={{ fontSize: '11.5px', padding: '10px', borderRadius: '10px', backgroundColor: 'var(--bg-inset)', border: '1px solid var(--border-color)', wordBreak: 'break-all', marginBottom: '14px' }}>
              {detailRecord.result.vectorString}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '12.5px', marginBottom: '14px' }}>
              <div><strong>CVE ID:</strong> {detailRecord.vulnerabilityInfo.cveId || 'Not Assigned'}</div>
              <div><strong>Status:</strong> {detailRecord.vulnerabilityInfo.status}</div>
              <div><strong>Product:</strong> {detailRecord.vulnerabilityInfo.affectedProduct || 'N/A'}</div>
              <div><strong>Version:</strong> {detailRecord.vulnerabilityInfo.affectedVersion || 'N/A'}</div>
              <div><strong>Category:</strong> {detailRecord.vulnerabilityInfo.category}</div>
              <div><strong>Updated:</strong> {new Date(detailRecord.updatedAt).toLocaleString()}</div>
            </div>

            {detailRecord.vulnerabilityInfo.description && (
              <div style={{ fontSize: '13px', marginBottom: '12px' }}>
                <strong>Description:</strong>
                <p style={{ margin: '4px 0 0', color: 'var(--text-secondary)' }}>
                  {detailRecord.vulnerabilityInfo.description}
                </p>
              </div>
            )}

            {detailRecord.vulnerabilityInfo.notes && (
              <div style={{ fontSize: '13px', marginBottom: '16px' }}>
                <strong>Assessment Notes:</strong>
                <p style={{ margin: '4px 0 0', color: 'var(--text-secondary)' }}>
                  {detailRecord.vulnerabilityInfo.notes}
                </p>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button type="button" className="btn" onClick={() => setDetailRecord(null)}>
                Close
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  const target = detailRecord;
                  setDetailRecord(null);
                  onOpenReport(target);
                }}
              >
                Open Full Report
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirm Delete Modal */}
      {confirmDeleteRecord && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteRecord(null)}>
          <div className="modal-panel" style={{ maxWidth: '420px' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Confirm deletion">
            <h2 style={{ margin: '0 0 8px', fontSize: '17px' }}>Delete Assessment Record?</h2>
            <p style={{ margin: '0 0 18px', fontSize: '13px', color: 'var(--text-secondary)' }}>
              Are you sure you want to permanently delete <strong>{confirmDeleteRecord.vulnerabilityInfo.name}</strong> ({confirmDeleteRecord.id})? This action cannot be undone.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button type="button" className="btn" onClick={() => setConfirmDeleteRecord(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => {
                  onDeleteAssessment(confirmDeleteRecord.id);
                  setConfirmDeleteRecord(null);
                }}
              >
                Delete Permanently
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
