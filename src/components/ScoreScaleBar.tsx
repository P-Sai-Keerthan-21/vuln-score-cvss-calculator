import React from 'react';
import { SeverityRating } from '../types/cvss';

interface ScoreScaleBarProps {
  score: number;
  severity: SeverityRating;
  invertedOnPanel?: boolean;
}

export const ScoreScaleBar: React.FC<ScoreScaleBarProps> = ({
  score,
  severity,
  invertedOnPanel = false,
}) => {
  const pct = Math.max(0, Math.min(100, (score / 10) * 100));

  return (
    <div>
      <div
        style={{
          position: 'relative',
          height: '8px',
          borderRadius: '999px',
          background: invertedOnPanel
            ? 'rgba(41, 42, 36, 0.16)'
            : 'var(--bg-inset)',
          overflow: 'visible',
          display: 'flex',
        }}
        aria-label={`CVSS Score Scale: ${score.toFixed(1)} out of 10 (${severity})`}
      >
        <div style={{ width: '1%', background: 'var(--sev-none)', borderRadius: '999px 0 0 999px', opacity: 0.7 }} />
        <div style={{ width: '38%', background: 'var(--sev-low)', opacity: 0.75 }} />
        <div style={{ width: '30%', background: 'var(--sev-medium)', opacity: 0.8 }} />
        <div style={{ width: '20%', background: 'var(--sev-high)', opacity: 0.85 }} />
        <div style={{ width: '11%', background: 'var(--sev-critical)', borderRadius: '0 999px 999px 0', opacity: 0.9 }} />
        <div
          style={{
            position: 'absolute',
            left: `calc(${pct}% - 7px)`,
            top: '-3px',
            width: '14px',
            height: '14px',
            borderRadius: '50%',
            backgroundColor: '#F9F7EC',
            border: '3px solid #292A24',
            boxShadow: '0 1px 4px rgba(0,0,0,0.25)',
            transition: 'left 0.18s ease',
          }}
        />
      </div>
      <div
        className="mono"
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          fontSize: '10px',
          marginTop: '6px',
          opacity: 0.75,
        }}
      >
        <span>0.0</span>
        <span>3.9</span>
        <span>6.9</span>
        <span>8.9</span>
        <span>10.0</span>
      </div>
    </div>
  );
};
