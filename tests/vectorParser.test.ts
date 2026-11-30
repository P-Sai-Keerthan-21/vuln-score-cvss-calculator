import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseCvssVector } from '../src/engine/vectorParser';
import { validateVulnerabilityInfo } from '../src/utils/validation';
import { generateVulnerabilityAnalysis } from '../src/engine/vulnerabilityAnalysis';
import { calculateCvss40Score, DEFAULT_CVSS40_METRICS } from '../src/engine/cvss40Engine';

describe('CVSS Vector Parser, Analysis & Validation Utilities', () => {
  it('parses valid CVSS v4.0 and v3.1 vectors and defaults omitted optional metrics to X', () => {
    const v4 = parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    assert.equal(v4.ok, true);
    if (v4.ok) {
      assert.equal(v4.version, '4.0');
      assert.equal(v4.metrics40?.E, 'X');
      assert.equal(v4.metrics40?.S, 'X');
    }

    const v3 = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N');
    assert.equal(v3.ok, true);
    if (v3.ok) {
      assert.equal(v3.version, '3.1');
      assert.equal(v3.metrics31?.E, 'X');
    }
  });

  it('rejects malformed, unsupported, duplicate, out-of-order, and incomplete vectors', () => {
    assert.equal(parseCvssVector('').ok, false);
    assert.equal(parseCvssVector('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').ok, false);
    assert.equal(parseCvssVector('INVALID/AV:N').ok, false);
    assert.equal(parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N').ok, false);
    assert.equal(parseCvssVector('CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:N/A:N').ok, false);
    assert.equal(parseCvssVector('CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').ok, false);
  });

  it('validates vulnerability info fields cleanly', () => {
    const emptyErr = validateVulnerabilityInfo({
      name: '',
      cveId: 'BAD-CVE',
      affectedProduct: '',
      affectedVersion: '',
      description: '',
      discoveryDate: '',
      notes: '',
      category: 'Other',
      status: 'Open',
    });
    assert.ok(emptyErr.name);
    assert.ok(emptyErr.cveId);

    const okErr = validateVulnerabilityInfo({
      name: 'SQL Injection in Login',
      cveId: 'CVE-2024-12345',
      affectedProduct: 'AuthService',
      affectedVersion: '1.0',
      description: 'Test',
      discoveryDate: '2026-10-01',
      notes: '',
      category: 'Injection',
      status: 'Open',
    });
    assert.equal(Object.keys(okErr).length, 0);
  });

  it('generates contextual vulnerability analysis and recommendations', () => {
    const metrics = {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N' as const,
      PR: 'N' as const,
      VC: 'H' as const,
      VI: 'H' as const,
      VA: 'H' as const,
    };
    const score = calculateCvss40Score(metrics);
    const analysis = generateVulnerabilityAnalysis('4.0', score, metrics);
    assert.ok(analysis.exploitabilityPoints.length >= 4);
    assert.ok(analysis.impactPoints.length >= 2);
    assert.ok(analysis.recommendations.length >= 3);
    assert.ok(analysis.severityExplanation.includes('9.3'));
  });
});
