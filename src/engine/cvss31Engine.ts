import { Cvss31Metrics, CvssScoreResult, SeverityRating } from '../types/cvss';

export const DEFAULT_CVSS31_METRICS: Cvss31Metrics = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'N',
  I: 'N',
  A: 'N',
  E: 'X',
  RL: 'X',
  RC: 'X',
  CR: 'X',
  IR: 'X',
  AR: 'X',
  MAV: 'X',
  MAC: 'X',
  MPR: 'X',
  MUI: 'X',
  MS: 'X',
  MC: 'X',
  MI: 'X',
  MA: 'X',
};

export const CVSS31_BASE_KEYS: (keyof Cvss31Metrics)[] = [
  'AV',
  'AC',
  'PR',
  'UI',
  'S',
  'C',
  'I',
  'A',
];

export const CVSS31_TEMPORAL_KEYS: (keyof Cvss31Metrics)[] = ['E', 'RL', 'RC'];

export const CVSS31_ENVIRONMENTAL_KEYS: (keyof Cvss31Metrics)[] = [
  'CR',
  'IR',
  'AR',
  'MAV',
  'MAC',
  'MPR',
  'MUI',
  'MS',
  'MC',
  'MI',
  'MA',
];

const AV_WEIGHTS: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_WEIGHTS: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_WEIGHTS_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_WEIGHTS_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_WEIGHTS: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA_WEIGHTS: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

const E_WEIGHTS: Record<string, number> = { X: 1, U: 0.91, P: 0.94, F: 0.97, H: 1 };
const RL_WEIGHTS: Record<string, number> = { X: 1, O: 0.95, T: 0.96, W: 0.97, U: 1 };
const RC_WEIGHTS: Record<string, number> = { X: 1, U: 0.92, R: 0.96, C: 1 };
const REQ_WEIGHTS: Record<string, number> = { X: 1, L: 0.5, M: 1, H: 1.5 };

/**
 * Official FIRST CVSS v3.1 Roundup function using integer scaling to prevent
 * IEEE-754 floating-point precision drift.
 */
export function roundup31(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function getCvss31Severity(score: number): SeverityRating {
  if (score === 0) return 'None';
  if (score <= 3.9) return 'Low';
  if (score <= 6.9) return 'Medium';
  if (score <= 8.9) return 'High';
  return 'Critical';
}

export function generateCvss31VectorString(metrics: Cvss31Metrics): string {
  const parts: string[] = ['CVSS:3.1'];
  for (const key of CVSS31_BASE_KEYS) {
    parts.push(`${key}:${metrics[key]}`);
  }
  for (const key of CVSS31_TEMPORAL_KEYS) {
    if (metrics[key] !== 'X') {
      parts.push(`${key}:${metrics[key]}`);
    }
  }
  for (const key of CVSS31_ENVIRONMENTAL_KEYS) {
    if (metrics[key] !== 'X') {
      parts.push(`${key}:${metrics[key]}`);
    }
  }
  return parts.join('/');
}

export function calculateCvss31Score(metrics: Cvss31Metrics): CvssScoreResult {
  const iss = 1 - (1 - CIA_WEIGHTS[metrics.C]) * (1 - CIA_WEIGHTS[metrics.I]) * (1 - CIA_WEIGHTS[metrics.A]);

  const impact =
    metrics.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const prWeight =
    metrics.S === 'U' ? PR_WEIGHTS_UNCHANGED[metrics.PR] : PR_WEIGHTS_CHANGED[metrics.PR];

  const exploitability =
    8.22 * AV_WEIGHTS[metrics.AV] * AC_WEIGHTS[metrics.AC] * prWeight * UI_WEIGHTS[metrics.UI];

  let baseScore = 0;
  if (impact > 0) {
    baseScore =
      metrics.S === 'U'
        ? roundup31(Math.min(impact + exploitability, 10))
        : roundup31(Math.min(1.08 * (impact + exploitability), 10));
  }

  const eWeight = E_WEIGHTS[metrics.E];
  const rlWeight = RL_WEIGHTS[metrics.RL];
  const rcWeight = RC_WEIGHTS[metrics.RC];

  const temporalScore = roundup31(baseScore * eWeight * rlWeight * rcWeight);

  // Environmental calculation
  const effS = metrics.MS !== 'X' ? metrics.MS : metrics.S;
  const effAV = metrics.MAV !== 'X' ? metrics.MAV : metrics.AV;
  const effAC = metrics.MAC !== 'X' ? metrics.MAC : metrics.AC;
  const effPR = metrics.MPR !== 'X' ? metrics.MPR : metrics.PR;
  const effUI = metrics.MUI !== 'X' ? metrics.MUI : metrics.UI;
  const effC = metrics.MC !== 'X' ? metrics.MC : metrics.C;
  const effI = metrics.MI !== 'X' ? metrics.MI : metrics.I;
  const effA = metrics.MA !== 'X' ? metrics.MA : metrics.A;

  const cr = REQ_WEIGHTS[metrics.CR];
  const ir = REQ_WEIGHTS[metrics.IR];
  const ar = REQ_WEIGHTS[metrics.AR];

  const miss = Math.min(
    1 - (1 - cr * CIA_WEIGHTS[effC]) * (1 - ir * CIA_WEIGHTS[effI]) * (1 - ar * CIA_WEIGHTS[effA]),
    0.915
  );

  const modifiedImpact =
    effS === 'U'
      ? 6.42 * miss
      : 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss * 0.9731 - 0.02, 13);

  const effPrWeight =
    effS === 'U' ? PR_WEIGHTS_UNCHANGED[effPR] : PR_WEIGHTS_CHANGED[effPR];

  const modifiedExploitability =
    8.22 * AV_WEIGHTS[effAV] * AC_WEIGHTS[effAC] * effPrWeight * UI_WEIGHTS[effUI];

  let environmentalScore = 0;
  if (modifiedImpact > 0) {
    const modBase =
      effS === 'U'
        ? roundup31(Math.min(modifiedImpact + modifiedExploitability, 10))
        : roundup31(Math.min(1.08 * (modifiedImpact + modifiedExploitability), 10));
    environmentalScore = roundup31(modBase * eWeight * rlWeight * rcWeight);
  }

  const hasTemporal = CVSS31_TEMPORAL_KEYS.some((k) => metrics[k] !== 'X');
  const hasEnvironmental = CVSS31_ENVIRONMENTAL_KEYS.some((k) => metrics[k] !== 'X');

  let overallScore = baseScore;
  let nomenclature = 'CVSS v3.1 Base';
  const groups: string[] = ['Base'];

  if (hasEnvironmental) {
    overallScore = environmentalScore;
    nomenclature = hasTemporal ? 'CVSS v3.1 Environmental (B+T+E)' : 'CVSS v3.1 Environmental (B+E)';
    if (hasTemporal) groups.push('Temporal');
    groups.push('Environmental');
  } else if (hasTemporal) {
    overallScore = temporalScore;
    nomenclature = 'CVSS v3.1 Temporal (B+T)';
    groups.push('Temporal');
  }

  return {
    version: '3.1',
    score: overallScore,
    baseScore,
    temporalScore,
    environmentalScore,
    impactSubScore: Math.round(Math.max(0, impact) * 10) / 10,
    exploitabilitySubScore: Math.round(exploitability * 10) / 10,
    severity: getCvss31Severity(overallScore),
    vectorString: generateCvss31VectorString(metrics),
    nomenclature,
    metricGroupsConsidered: groups,
  };
}
