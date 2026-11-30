import { AppSettings, AssessmentRecord } from '../types/cvss';

const ASSESSMENTS_STORAGE_KEY = 'vulnscore_assessments_v1';
const SETTINGS_STORAGE_KEY = 'vulnscore_settings_v1';

export const DEFAULT_SETTINGS: AppSettings = {
  theme: 'light',
  defaultCvssVersion: '4.0',
  assessorName: 'Security Analyst',
  organizationName: 'VAPT Laboratory — Experiment 1',
  courseLabel: 'Vulnerability Assessment & Penetration Testing',
};

export function loadAssessments(): AssessmentRecord[] {
  try {
    const raw = localStorage.getItem(ASSESSMENTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed;
  } catch {
    return [];
  }
}

export function saveAssessments(records: AssessmentRecord[]): void {
  localStorage.setItem(ASSESSMENTS_STORAGE_KEY, JSON.stringify(records));
}

export function upsertAssessment(record: AssessmentRecord): AssessmentRecord[] {
  const existing = loadAssessments();
  const idx = existing.findIndex((r) => r.id === record.id);
  const updated =
    idx >= 0
      ? existing.map((r, i) => (i === idx ? record : r))
      : [record, ...existing];
  saveAssessments(updated);
  return updated;
}

export function deleteAssessmentById(id: string): AssessmentRecord[] {
  const existing = loadAssessments();
  const filtered = existing.filter((r) => r.id !== id);
  saveAssessments(filtered);
  return filtered;
}

export function clearAllAssessments(): void {
  localStorage.removeItem(ASSESSMENTS_STORAGE_KEY);
}

export function generateAssessmentId(): string {
  const year = new Date().getFullYear();
  const randomSuffix = Math.floor(1000 + Math.random() * 9000);
  const ts = Date.now().toString(36).slice(-3).toUpperCase();
  return `VS-${year}-${ts}${randomSuffix}`;
}

export function loadSettings(): AppSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: AppSettings): void {
  localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
}
