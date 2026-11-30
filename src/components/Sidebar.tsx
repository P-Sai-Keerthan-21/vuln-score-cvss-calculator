import React from 'react';
import {
  LayoutDashboard,
  SlidersHorizontal,
  FileSearch,
  History,
  FileText,
  BookOpen,
  Settings,
  ShieldCheck,
  X,
} from 'lucide-react';
import { CvssVersion, NavigationTab } from '../types/cvss';

interface SidebarProps {
  activeTab: NavigationTab;
  onSelectTab: (tab: NavigationTab) => void;
  cvssVersion: CvssVersion;
  assessmentCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: { id: NavigationTab; label: string; icon: React.ComponentType<{ size?: number }> }[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'calculator', label: 'CVSS Calculator', icon: SlidersHorizontal },
  { id: 'analysis', label: 'Vulnerability Analysis', icon: FileSearch },
  { id: 'history', label: 'Assessment History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'guide', label: 'Learning Guide', icon: BookOpen },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  cvssVersion,
  assessmentCount,
  mobileOpen,
  onCloseMobile,
}) => {
  return (
    <aside className={`sidebar ${mobileOpen ? 'open' : ''}`} aria-label="Main navigation">
      <div className="sidebar-brand">
        <div className="brand-mark" aria-hidden="true">
          <ShieldCheck size={17} strokeWidth={1.9} />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="brand-title">VULN//SCORE</div>
          <div className="brand-subtitle">CVSS Vulnerability Assessment</div>
        </div>
        {mobileOpen && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            style={{ padding: '4px' }}
          >
            <X size={15} />
          </button>
        )}
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${isActive ? 'active' : ''}`}
              onClick={() => {
                onSelectTab(item.id);
                onCloseMobile();
              }}
              aria-current={isActive ? 'page' : undefined}
            >
              <Icon size={16} />
              <span style={{ flex: 1 }}>{item.label}</span>
              {item.id === 'history' && assessmentCount > 0 && (
                <span
                  className="mono"
                  style={{
                    fontSize: '10.5px',
                    padding: '1px 6px',
                    borderRadius: '999px',
                    backgroundColor: 'var(--bg-inset)',
                    border: '1px solid var(--border-color)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {assessmentCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span>Active Standard</span>
          <span className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
            v{cvssVersion}
          </span>
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span>Release</span>
          <span className="mono">v1.0.0 · Exp 1</span>
        </div>
      </div>
    </aside>
  );
};
