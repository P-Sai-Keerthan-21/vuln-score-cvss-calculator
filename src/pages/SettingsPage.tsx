import React, { useState } from 'react';
import { Download, Moon, Sun, Trash2 } from 'lucide-react';
import { AppSettings, AssessmentRecord, CvssVersion } from '../types/cvss';

interface SettingsPageProps {
  settings: AppSettings;
  onUpdateSettings: (next: AppSettings) => void;
  assessments: AssessmentRecord[];
  onClearAllAssessments: () => void;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  settings,
  onUpdateSettings,
  assessments,
  onClearAllAssessments,
  onNotify,
}) => {
  const [confirmClear, setConfirmClear] = useState(false);

  const handleExportAll = () => {
    const blob = new Blob([JSON.stringify(assessments, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vulnscore_assessments_${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onNotify(`Exported ${assessments.length} assessment(s).`);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">
            Configure theme appearance, default CVSS standard, laboratory report metadata, and local storage data.
          </p>
        </div>
      </div>

      <div className="dashboard-top-grid">
        <section className="card col-6">
          <div className="card-header">
            <div>
              <h2 className="card-title">Appearance &amp; Standard Preferences</h2>
              <p className="card-subtitle">Changes persist automatically across browser sessions</p>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="field-group">
              <span className="field-label">Interface Theme</span>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button
                  type="button"
                  className={`btn ${settings.theme === 'light' ? 'btn-primary' : ''}`}
                  onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
                >
                  <Sun size={14} /> Editorial Ivory (Light)
                </button>
                <button
                  type="button"
                  className={`btn ${settings.theme === 'dark' ? 'btn-primary' : ''}`}
                  onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
                >
                  <Moon size={14} /> Charcoal Graphite (Dark)
                </button>
              </div>
            </div>

            <div className="field-group">
              <label className="field-label" htmlFor="default-cvss">
                Default CVSS Standard for New Assessments
              </label>
              <select
                id="default-cvss"
                className="select"
                value={settings.defaultCvssVersion}
                onChange={(e) =>
                  onUpdateSettings({
                    ...settings,
                    defaultCvssVersion: e.target.value as CvssVersion,
                  })
                }
              >
                <option value="4.0">CVSS v4.0 (Recommended Default)</option>
                <option value="3.1">CVSS v3.1</option>
              </select>
            </div>
          </div>
        </section>

        <section className="card col-6">
          <div className="card-header">
            <div>
              <h2 className="card-title">Report Header Metadata</h2>
              <p className="card-subtitle">Included automatically in printable and PDF laboratory reports</p>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div className="field-group">
              <label className="field-label" htmlFor="assessor-name">Assessor / Student Name</label>
              <input
                id="assessor-name"
                type="text"
                className="input"
                value={settings.assessorName}
                onChange={(e) => onUpdateSettings({ ...settings, assessorName: e.target.value })}
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="org-name">Laboratory / Organization</label>
              <input
                id="org-name"
                type="text"
                className="input"
                value={settings.organizationName}
                onChange={(e) => onUpdateSettings({ ...settings, organizationName: e.target.value })}
              />
            </div>
            <div className="field-group">
              <label className="field-label" htmlFor="course-label">Course / Subject Label</label>
              <input
                id="course-label"
                type="text"
                className="input"
                value={settings.courseLabel}
                onChange={(e) => onUpdateSettings({ ...settings, courseLabel: e.target.value })}
              />
            </div>
          </div>
        </section>

        <section className="card col-12">
          <div className="card-header">
            <div>
              <h2 className="card-title">LocalStorage Data Management</h2>
              <p className="card-subtitle">
                Currently storing <span className="mono">{assessments.length}</span> assessment record(s) in browser LocalStorage
              </p>
            </div>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
            <button
              type="button"
              className="btn"
              disabled={assessments.length === 0}
              onClick={handleExportAll}
            >
              <Download size={14} /> Export All Records (JSON)
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={assessments.length === 0}
              onClick={() => setConfirmClear(true)}
            >
              <Trash2 size={14} /> Clear All Stored Assessments
            </button>
          </div>
        </section>
      </div>

      {confirmClear && (
        <div className="modal-backdrop" onClick={() => setConfirmClear(false)}>
          <div className="modal-panel" style={{ maxWidth: '420px' }} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label="Confirm clear all assessments">
            <h2 style={{ margin: '0 0 8px', fontSize: '17px' }}>Clear All Saved Assessments?</h2>
            <p style={{ margin: '0 0 18px', fontSize: '13px', color: 'var(--text-secondary)' }}>
              This will permanently remove all {assessments.length} record(s) from browser LocalStorage.
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button type="button" className="btn" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => {
                  onClearAllAssessments();
                  setConfirmClear(false);
                }}
              >
                Clear All
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
