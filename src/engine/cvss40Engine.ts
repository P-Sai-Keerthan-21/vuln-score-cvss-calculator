import {
  Cvss40Metrics,
  Cvss40Nomenclature,
  CvssScoreResult,
  SeverityRating,
} from '../types/cvss';
import {
  CVSS40_MACROVECTOR_LOOKUP,
  CVSS40_MAX_COMPOSED,
  CVSS40_MAX_SEVERITY,
} from './cvss40Lookup';

export const DEFAULT_CVSS40_METRICS: Cvss40Metrics = {
  AV: 'N',
  AC: 'L',
  AT: 'N',
  PR: 'N',
  UI: 'N',
  VC: 'N',
  VI: 'N',
  VA: 'N',
  SC: 'N',
  SI: 'N',
  SA: 'N',
  E: 'X',
  CR: 'X',
  IR: 'X',
  AR: 'X',
  MAV: 'X',
  MAC: 'X',
  MAT: 'X',
  MPR: 'X',
  MUI: 'X',
  MVC: 'X',
  MVI: 'X',
  MVA: 'X',
  MSC: 'X',
  MSI: 'X',
  MSA: 'X',
  S: 'X',
  AU: 'X',
  R: 'X',
  V: 'X',
  RE: 'X',
  U: 'X',
};

const AV_LEVELS: Record<string, number> = { N: 0.0, A: 0.1, L: 0.2, P: 0.3 };
const PR_LEVELS: Record<string, number> = { N: 0.0, L: 0.1, H: 0.2 };
const UI_LEVELS: Record<string, number> = { N: 0.0, P: 0.1, A: 0.2 };

const AC_LEVELS: Record<string, number> = { L: 0.0, H: 0.1 };
const AT_LEVELS: Record<string, number> = { N: 0.0, P: 0.1 };

const VC_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };
const VI_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };
const VA_LEVELS: Record<string, number> = { H: 0.0, L: 0.1, N: 0.2 };

const SC_LEVELS: Record<string, number> = { H: 0.1, L: 0.2, N: 0.3 };
const SI_LEVELS: Record<string, number> = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 };
const SA_LEVELS: Record<string, number> = { S: 0.0, H: 0.1, L: 0.2, N: 0.3 };

const CR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };
const IR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };
const AR_LEVELS: Record<string, number> = { H: 0.0, M: 0.1, L: 0.2 };

export const CVSS40_BASE_KEYS: (keyof Cvss40Metrics)[] = [
  'AV',
  'AC',
  'AT',
  'PR',
  'UI',
  'VC',
  'VI',
  'VA',
  'SC',
  'SI',
  'SA',
];

export const CVSS40_THREAT_KEYS: (keyof Cvss40Metrics)[] = ['E'];

export const CVSS40_ENVIRONMENTAL_KEYS: (keyof Cvss40Metrics)[] = [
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
];

export const CVSS40_SUPPLEMENTAL_KEYS: (keyof Cvss40Metrics)[] = [
  'S',
  'AU',
  'R',
  'V',
  'RE',
  'U',
];

export function getSeverityFromScore(score: number): SeverityRating {
  if (score === 0) return 'None';
  if (score <= 3.9) return 'Low';
  if (score <= 6.9) return 'Medium';
  if (score <= 8.9) return 'High';
  return 'Critical';
}

export function getEffectiveCvss40Metric(
  metrics: Cvss40Metrics,
  metric: keyof Cvss40Metrics
): string {
  const selected = metrics[metric];

  // If E=X, defaults to worst case E=A
  if (metric === 'E' && selected === 'X') {
    return 'A';
  }
  // If CR=X, IR=X, AR=X, default to worst case H
  if ((metric === 'CR' || metric === 'IR' || metric === 'AR') && selected === 'X') {
    return 'H';
  }

  const modifiedKey = ('M' + metric) as keyof Cvss40Metrics;
  if (modifiedKey in metrics) {
    const modifiedSelected = metrics[modifiedKey];
    if (modifiedSelected !== 'X') {
      return modifiedSelected;
    }
  }

  return selected;
}

function extractValueMetric(metric: string, str: string): string {
  const idx = str.indexOf(metric + ':');
  if (idx === -1) return '';
  const extracted = str.slice(idx + metric.length + 1);
  const slashIdx = extracted.indexOf('/');
  return slashIdx > 0 ? extracted.substring(0, slashIdx) : extracted;
}

export function computeCvss40MacroVector(metrics: Cvss40Metrics): string {
  const m = (key: keyof Cvss40Metrics) => getEffectiveCvss40Metric(metrics, key);

  // EQ1
  let eq1 = '2';
  if (m('AV') === 'N' && m('PR') === 'N' && m('UI') === 'N') {
    eq1 = '0';
  } else if (
    (m('AV') === 'N' || m('PR') === 'N' || m('UI') === 'N') &&
    !(m('AV') === 'N' && m('PR') === 'N' && m('UI') === 'N') &&
    m('AV') !== 'P'
  ) {
    eq1 = '1';
  }

  // EQ2
  const eq2 = m('AC') === 'L' && m('AT') === 'N' ? '0' : '1';

  // EQ3
  let eq3 = '2';
  if (m('VC') === 'H' && m('VI') === 'H') {
    eq3 = '0';
  } else if (
    !(m('VC') === 'H' && m('VI') === 'H') &&
    (m('VC') === 'H' || m('VI') === 'H' || m('VA') === 'H')
  ) {
    eq3 = '1';
  }

  // EQ4
  let eq4 = '2';
  if (m('MSI') === 'S' || m('MSA') === 'S') {
    eq4 = '0';
  } else if (m('SC') === 'H' || m('SI') === 'H' || m('SA') === 'H') {
    eq4 = '1';
  }

  // EQ5
  let eq5 = '0';
  if (m('E') === 'P') {
    eq5 = '1';
  } else if (m('E') === 'U') {
    eq5 = '2';
  }

  // EQ6
  const eq6 =
    (m('CR') === 'H' && m('VC') === 'H') ||
    (m('IR') === 'H' && m('VI') === 'H') ||
    (m('AR') === 'H' && m('VA') === 'H')
      ? '0'
      : '1';

  return eq1 + eq2 + eq3 + eq4 + eq5 + eq6;
}

function computeRawCvss40Score(metrics: Cvss40Metrics): {
  score: number;
  macroVector: string;
} {
  const m = (key: keyof Cvss40Metrics) => getEffectiveCvss40Metric(metrics, key);
  const macroVectorResult = computeCvss40MacroVector(metrics);

  // Shortcut for no impact on either system
  if ((['VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const).every((k) => m(k) === 'N')) {
    return { score: 0.0, macroVector: macroVectorResult };
  }

  let value = CVSS40_MACROVECTOR_LOOKUP[macroVectorResult];
  if (value === undefined) {
    return { score: 0.0, macroVector: macroVectorResult };
  }

  const eq1 = parseInt(macroVectorResult[0], 10);
  const eq2 = parseInt(macroVectorResult[1], 10);
  const eq3 = parseInt(macroVectorResult[2], 10);
  const eq4 = parseInt(macroVectorResult[3], 10);
  const eq5 = parseInt(macroVectorResult[4], 10);
  const eq6 = parseInt(macroVectorResult[5], 10);

  const eq1NextLowerMacro = `${eq1 + 1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
  const eq2NextLowerMacro = `${eq1}${eq2 + 1}${eq3}${eq4}${eq5}${eq6}`;
  const eq4NextLowerMacro = `${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`;
  const eq5NextLowerMacro = `${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`;

  const scoreEq1NextLower = CVSS40_MACROVECTOR_LOOKUP[eq1NextLowerMacro];
  const scoreEq2NextLower = CVSS40_MACROVECTOR_LOOKUP[eq2NextLowerMacro];
  const scoreEq4NextLower = CVSS40_MACROVECTOR_LOOKUP[eq4NextLowerMacro];
  const scoreEq5NextLower = CVSS40_MACROVECTOR_LOOKUP[eq5NextLowerMacro];

  let scoreEq3Eq6NextLower: number | undefined;
  if (eq3 === 1 && eq6 === 1) {
    scoreEq3Eq6NextLower = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
  } else if (eq3 === 0 && eq6 === 1) {
    scoreEq3Eq6NextLower = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
  } else if (eq3 === 1 && eq6 === 0) {
    scoreEq3Eq6NextLower = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
  } else if (eq3 === 0 && eq6 === 0) {
    const left = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
    const right = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
    scoreEq3Eq6NextLower = left > right ? left : right;
  } else {
    scoreEq3Eq6NextLower = CVSS40_MACROVECTOR_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`];
  }

  const eq1Maxes = CVSS40_MAX_COMPOSED.eq1[String(eq1)];
  const eq2Maxes = CVSS40_MAX_COMPOSED.eq2[String(eq2)];
  const eq3Eq6Maxes = CVSS40_MAX_COMPOSED.eq3[String(eq3)][String(eq6)];
  const eq4Maxes = CVSS40_MAX_COMPOSED.eq4[String(eq4)];
  const eq5Maxes = CVSS40_MAX_COMPOSED.eq5[String(eq5)];

  const maxVectors: string[] = [];
  for (const e1 of eq1Maxes) {
    for (const e2 of eq2Maxes) {
      for (const e36 of eq3Eq6Maxes) {
        for (const e4 of eq4Maxes) {
          for (const e5 of eq5Maxes) {
            maxVectors.push(e1 + e2 + e36 + e4 + e5);
          }
        }
      }
    }
  }

  let distAV = 0;
  let distPR = 0;
  let distUI = 0;
  let distAC = 0;
  let distAT = 0;
  let distVC = 0;
  let distVI = 0;
  let distVA = 0;
  let distSC = 0;
  let distSI = 0;
  let distSA = 0;
  let distCR = 0;
  let distIR = 0;
  let distAR = 0;

  for (const maxVector of maxVectors) {
    distAV = AV_LEVELS[m('AV')] - AV_LEVELS[extractValueMetric('AV', maxVector)];
    distPR = PR_LEVELS[m('PR')] - PR_LEVELS[extractValueMetric('PR', maxVector)];
    distUI = UI_LEVELS[m('UI')] - UI_LEVELS[extractValueMetric('UI', maxVector)];
    distAC = AC_LEVELS[m('AC')] - AC_LEVELS[extractValueMetric('AC', maxVector)];
    distAT = AT_LEVELS[m('AT')] - AT_LEVELS[extractValueMetric('AT', maxVector)];
    distVC = VC_LEVELS[m('VC')] - VC_LEVELS[extractValueMetric('VC', maxVector)];
    distVI = VI_LEVELS[m('VI')] - VI_LEVELS[extractValueMetric('VI', maxVector)];
    distVA = VA_LEVELS[m('VA')] - VA_LEVELS[extractValueMetric('VA', maxVector)];
    distSC = SC_LEVELS[m('SC')] - SC_LEVELS[extractValueMetric('SC', maxVector)];
    distSI = SI_LEVELS[m('SI')] - SI_LEVELS[extractValueMetric('SI', maxVector)];
    distSA = SA_LEVELS[m('SA')] - SA_LEVELS[extractValueMetric('SA', maxVector)];
    distCR = CR_LEVELS[m('CR')] - CR_LEVELS[extractValueMetric('CR', maxVector)];
    distIR = IR_LEVELS[m('IR')] - IR_LEVELS[extractValueMetric('IR', maxVector)];
    distAR = AR_LEVELS[m('AR')] - AR_LEVELS[extractValueMetric('AR', maxVector)];

    if (
      [
        distAV,
        distPR,
        distUI,
        distAC,
        distAT,
        distVC,
        distVI,
        distVA,
        distSC,
        distSI,
        distSA,
        distCR,
        distIR,
        distAR,
      ].some((d) => d < 0)
    ) {
      continue;
    }
    break;
  }

  const currentDistEq1 = distAV + distPR + distUI;
  const currentDistEq2 = distAC + distAT;
  const currentDistEq3Eq6 = distVC + distVI + distVA + distCR + distIR + distAR;
  const currentDistEq4 = distSC + distSI + distSA;

  const step = 0.1;

  const availableEq1 = scoreEq1NextLower !== undefined ? value - scoreEq1NextLower : NaN;
  const availableEq2 = scoreEq2NextLower !== undefined ? value - scoreEq2NextLower : NaN;
  const availableEq3Eq6 = scoreEq3Eq6NextLower !== undefined ? value - scoreEq3Eq6NextLower : NaN;
  const availableEq4 = scoreEq4NextLower !== undefined ? value - scoreEq4NextLower : NaN;
  const availableEq5 = scoreEq5NextLower !== undefined ? value - scoreEq5NextLower : NaN;

  let nExistingLower = 0;
  let normEq1 = 0;
  let normEq2 = 0;
  let normEq3Eq6 = 0;
  let normEq4 = 0;
  const normEq5 = 0;

  const maxSevEq1 = CVSS40_MAX_SEVERITY.eq1[String(eq1)] * step;
  const maxSevEq2 = CVSS40_MAX_SEVERITY.eq2[String(eq2)] * step;
  const maxSevEq3Eq6 = CVSS40_MAX_SEVERITY.eq3eq6[String(eq3)][String(eq6)] * step;
  const maxSevEq4 = CVSS40_MAX_SEVERITY.eq4[String(eq4)] * step;

  if (!Number.isNaN(availableEq1)) {
    nExistingLower += 1;
    normEq1 = availableEq1 * (currentDistEq1 / maxSevEq1);
  }
  if (!Number.isNaN(availableEq2)) {
    nExistingLower += 1;
    normEq2 = availableEq2 * (currentDistEq2 / maxSevEq2);
  }
  if (!Number.isNaN(availableEq3Eq6)) {
    nExistingLower += 1;
    normEq3Eq6 = availableEq3Eq6 * (currentDistEq3Eq6 / maxSevEq3Eq6);
  }
  if (!Number.isNaN(availableEq4)) {
    nExistingLower += 1;
    normEq4 = availableEq4 * (currentDistEq4 / maxSevEq4);
  }
  if (!Number.isNaN(availableEq5)) {
    nExistingLower += 1;
  }

  const meanDistance =
    nExistingLower === 0
      ? 0
      : (normEq1 + normEq2 + normEq3Eq6 + normEq4 + normEq5) / nExistingLower;

  value -= meanDistance;
  if (value < 0) value = 0.0;
  if (value > 10) value = 10.0;

  return {
    score: Math.round(value * 10) / 10,
    macroVector: macroVectorResult,
  };
}

export function getCvss40Nomenclature(metrics: Cvss40Metrics): Cvss40Nomenclature {
  const hasThreat = metrics.E !== 'X';
  const hasEnvironmental = CVSS40_ENVIRONMENTAL_KEYS.some((k) => metrics[k] !== 'X');

  if (hasThreat && hasEnvironmental) return 'CVSS-BTE';
  if (hasThreat) return 'CVSS-BT';
  if (hasEnvironmental) return 'CVSS-BE';
  return 'CVSS-B';
}

export function generateCvss40VectorString(metrics: Cvss40Metrics): string {
  const parts: string[] = ['CVSS:4.0'];

  for (const key of CVSS40_BASE_KEYS) {
    parts.push(`${key}:${metrics[key]}`);
  }
  for (const key of CVSS40_THREAT_KEYS) {
    if (metrics[key] !== 'X') {
      parts.push(`${key}:${metrics[key]}`);
    }
  }
  for (const key of CVSS40_ENVIRONMENTAL_KEYS) {
    if (metrics[key] !== 'X') {
      parts.push(`${key}:${metrics[key]}`);
    }
  }
  for (const key of CVSS40_SUPPLEMENTAL_KEYS) {
    if (metrics[key] !== 'X') {
      parts.push(`${key}:${metrics[key]}`);
    }
  }

  return parts.join('/');
}

export function calculateCvss40Score(metrics: Cvss40Metrics): CvssScoreResult {
  const { score, macroVector } = computeRawCvss40Score(metrics);
  const baseOnlyMetrics: Cvss40Metrics = {
    ...DEFAULT_CVSS40_METRICS,
    AV: metrics.AV,
    AC: metrics.AC,
    AT: metrics.AT,
    PR: metrics.PR,
    UI: metrics.UI,
    VC: metrics.VC,
    VI: metrics.VI,
    VA: metrics.VA,
    SC: metrics.SC,
    SI: metrics.SI,
    SA: metrics.SA,
  };
  const baseResult = computeRawCvss40Score(baseOnlyMetrics);
  const nomenclature = getCvss40Nomenclature(metrics);
  const groups: string[] = ['Base'];
  if (metrics.E !== 'X') groups.push('Threat');
  if (CVSS40_ENVIRONMENTAL_KEYS.some((k) => metrics[k] !== 'X')) {
    groups.push('Environmental');
  }
  if (CVSS40_SUPPLEMENTAL_KEYS.some((k) => metrics[k] !== 'X')) {
    groups.push('Supplemental (Non-Scoring)');
  }

  return {
    version: '4.0',
    score,
    baseScore: baseResult.score,
    severity: getSeverityFromScore(score),
    vectorString: generateCvss40VectorString(metrics),
    nomenclature,
    metricGroupsConsidered: groups,
    macroVector,
  };
}
