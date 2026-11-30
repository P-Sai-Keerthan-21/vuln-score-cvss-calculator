import React from 'react';
import { SeverityRating } from '../types/cvss';

interface SeverityBadgeProps {
  severity: SeverityRating;
  score?: number;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, score }) => {
  const cls = `sev-badge sev-${severity.toLowerCase()}`;
  return (
    <span className={cls}>
      {score !== undefined && <span className="mono">{score.toFixed(1)}</span>}
      <span>{severity}</span>
    </span>
  );
};
