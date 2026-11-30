import { Cvss31Metrics, Cvss40Metrics, CvssVersion } from '../types/cvss';
import {
  CVSS40_BASE_KEYS,
  CVSS40_ENVIRONMENTAL_KEYS,
  CVSS40_SUPPLEMENTAL_KEYS,
  CVSS40_THREAT_KEYS,
  DEFAULT_CVSS40_METRICS,
} from './cvss40Engine';
import {
  CVSS31_BASE_KEYS,
  CVSS31_ENVIRONMENTAL_KEYS,
  CVSS31_TEMPORAL_KEYS,
  DEFAULT_CVSS31_METRICS,
} from './cvss31Engine';

export interface VectorParseSuccess {
  ok: true;
  version: CvssVersion;
  metrics40?: Cvss40Metrics;
  metrics31?: Cvss31Metrics;
}

export interface VectorParseError {
  ok: false;
  error: string;
}

export type VectorParseResult = VectorParseSuccess | VectorParseError;

const CVSS40_ALLOWED: Record<keyof Cvss40Metrics, readonly string[]> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  AT: ['N', 'P'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'P', 'A'],
  VC: ['H', 'L', 'N'],
  VI: ['H', 'L', 'N'],
  VA: ['H', 'L', 'N'],
  SC: ['H', 'L', 'N'],
  SI: ['H', 'L', 'N'],
  SA: ['H', 'L', 'N'],
  E: ['X', 'A', 'P', 'U'],
  CR: ['X', 'H', 'M', 'L'],
  IR: ['X', 'H', 'M', 'L'],
  AR: ['X', 'H', 'M', 'L'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MAT: ['X', 'N', 'P'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'P', 'A'],
  MVC: ['X', 'H', 'L', 'N'],
  MVI: ['X', 'H', 'L', 'N'],
  MVA: ['X', 'H', 'L', 'N'],
  MSC: ['X', 'H', 'L', 'N'],
  MSI: ['X', 'S', 'H', 'L', 'N'],
  MSA: ['X', 'S', 'H', 'L', 'N'],
  S: ['X', 'N', 'P'],
  AU: ['X', 'N', 'Y'],
  R: ['X', 'A', 'U', 'I'],
  V: ['X', 'D', 'C'],
  RE: ['X', 'L', 'M', 'H'],
  U: ['X', 'Clear', 'Green', 'Amber', 'Red'],
};

const CVSS31_ALLOWED: Record<keyof Cvss31Metrics, readonly string[]> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'R'],
  S: ['U', 'C'],
  C: ['H', 'L', 'N'],
  I: ['H', 'L', 'N'],
  A: ['H', 'L', 'N'],
  E: ['X', 'U', 'P', 'F', 'H'],
  RL: ['X', 'O', 'T', 'W', 'U'],
  RC: ['X', 'U', 'R', 'C'],
  CR: ['X', 'L', 'M', 'H'],
  IR: ['X', 'L', 'M', 'H'],
  AR: ['X', 'L', 'M', 'H'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'R'],
  MS: ['X', 'U', 'C'],
  MC: ['X', 'H', 'L', 'N'],
  MI: ['X', 'H', 'L', 'N'],
  MA: ['X', 'H', 'L', 'N'],
};

export function parseCvssVector(rawInput: string): VectorParseResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, error: 'Vector string cannot be empty.' };
  }

  if (trimmed.startsWith('CVSS:4.0/')) {
    return parseCvss40Vector(trimmed);
  }
  if (trimmed.startsWith('CVSS:3.1/')) {
    return parseCvss31Vector(trimmed);
  }
  if (trimmed.startsWith('CVSS:3.0/')) {
    return {
      ok: false,
      error: 'CVSS v3.0 vectors are not supported directly. Please use CVSS:4.0/ or CVSS:3.1/.',
    };
  }

  return {
    ok: false,
    error: 'Invalid vector prefix. Expected "CVSS:4.0/..." or "CVSS:3.1/...".',
  };
}

function parseCvss40Vector(vector: string): VectorParseResult {
  const segments = vector.split('/');
  const metricPairs = segments.slice(1);
  if (metricPairs.length === 0) {
    return { ok: false, error: 'CVSS v4.0 vector has no metrics after prefix.' };
  }

  const orderedKeys: (keyof Cvss40Metrics)[] = [
    ...CVSS40_BASE_KEYS,
    ...CVSS40_THREAT_KEYS,
    ...CVSS40_ENVIRONMENTAL_KEYS,
    ...CVSS40_SUPPLEMENTAL_KEYS,
  ];
  const seen = new Set<string>();
  const metrics: Cvss40Metrics = { ...DEFAULT_CVSS40_METRICS };
  let lastOrderIdx = -1;

  for (const segment of metricPairs) {
    if (!segment.includes(':')) {
      return {
        ok: false,
        error: `Malformed metric segment "${segment}". Expected KEY:VALUE format.`,
      };
    }
    const colonIdx = segment.indexOf(':');
    const key = segment.slice(0, colonIdx) as keyof Cvss40Metrics;
    const value = segment.slice(colonIdx + 1);

    if (!(key in CVSS40_ALLOWED)) {
      return { ok: false, error: `Unknown CVSS v4.0 metric "${key}".` };
    }
    if (seen.has(key)) {
      return { ok: false, error: `Duplicate CVSS v4.0 metric "${key}".` };
    }
    seen.add(key);

    const orderIdx = orderedKeys.indexOf(key);
    if (orderIdx < lastOrderIdx) {
      return {
        ok: false,
        error: `Metric "${key}" is out of official CVSS v4.0 canonical order.`,
      };
    }
    lastOrderIdx = orderIdx;

    if (!CVSS40_ALLOWED[key].includes(value)) {
      return {
        ok: false,
        error: `Invalid value "${value}" for CVSS v4.0 metric ${key}. Allowed: ${CVSS40_ALLOWED[key].join(', ')}.`,
      };
    }

    (metrics as unknown as Record<string, string>)[key] = value;
  }

  const missingBase = CVSS40_BASE_KEYS.filter((k) => !seen.has(k));
  if (missingBase.length > 0) {
    return {
      ok: false,
      error: `Missing mandatory CVSS v4.0 Base metric(s): ${missingBase.join(', ')}.`,
    };
  }

  return { ok: true, version: '4.0', metrics40: metrics };
}

function parseCvss31Vector(vector: string): VectorParseResult {
  const segments = vector.split('/');
  const metricPairs = segments.slice(1);
  if (metricPairs.length === 0) {
    return { ok: false, error: 'CVSS v3.1 vector has no metrics after prefix.' };
  }

  const orderedKeys: (keyof Cvss31Metrics)[] = [
    ...CVSS31_BASE_KEYS,
    ...CVSS31_TEMPORAL_KEYS,
    ...CVSS31_ENVIRONMENTAL_KEYS,
  ];
  const seen = new Set<string>();
  const metrics: Cvss31Metrics = { ...DEFAULT_CVSS31_METRICS };
  let lastOrderIdx = -1;

  for (const segment of metricPairs) {
    if (!segment.includes(':')) {
      return {
        ok: false,
        error: `Malformed metric segment "${segment}". Expected KEY:VALUE format.`,
      };
    }
    const colonIdx = segment.indexOf(':');
    const key = segment.slice(0, colonIdx) as keyof Cvss31Metrics;
    const value = segment.slice(colonIdx + 1);

    if (!(key in CVSS31_ALLOWED)) {
      return { ok: false, error: `Unknown CVSS v3.1 metric "${key}".` };
    }
    if (seen.has(key)) {
      return { ok: false, error: `Duplicate CVSS v3.1 metric "${key}".` };
    }
    seen.add(key);

    const orderIdx = orderedKeys.indexOf(key);
    if (orderIdx < lastOrderIdx) {
      return {
        ok: false,
        error: `Metric "${key}" is out of official CVSS v3.1 canonical order.`,
      };
    }
    lastOrderIdx = orderIdx;

    if (!CVSS31_ALLOWED[key].includes(value)) {
      return {
        ok: false,
        error: `Invalid value "${value}" for CVSS v3.1 metric ${key}. Allowed: ${CVSS31_ALLOWED[key].join(', ')}.`,
      };
    }

    (metrics as unknown as Record<string, string>)[key] = value;
  }

  const missingBase = CVSS31_BASE_KEYS.filter((k) => !seen.has(k));
  if (missingBase.length > 0) {
    return {
      ok: false,
      error: `Missing mandatory CVSS v3.1 Base metric(s): ${missingBase.join(', ')}.`,
    };
  }

  return { ok: true, version: '3.1', metrics31: metrics };
}
