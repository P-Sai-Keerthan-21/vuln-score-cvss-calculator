import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateCvss31Score,
  DEFAULT_CVSS31_METRICS,
  roundup31,
} from '../src/engine/cvss31Engine';
import { parseCvssVector } from '../src/engine/vectorParser';

function scoreVector31(vector: string) {
  const parsed = parseCvssVector(vector);
  if (!parsed.ok || !parsed.metrics31) {
    throw new Error(`Failed to parse vector ${vector}: ${!parsed.ok ? parsed.error : ''}`);
  }
  return calculateCvss31Score(parsed.metrics31);
}

describe('CVSS v3.1 Scoring Engine', () => {
  it('implements FIRST Roundup precision rules', () => {
    assert.equal(roundup31(4.0), 4.0);
    assert.equal(roundup31(4.02), 4.1);
    assert.equal(roundup31(0.1 + 0.2), 0.3);
    assert.equal(roundup31(9.91), 10.0);
  });

  it('scores default no-impact metrics as 0.0 (None)', () => {
    const res = calculateCvss31Score(DEFAULT_CVSS31_METRICS);
    assert.equal(res.score, 0.0);
    assert.equal(res.severity, 'None');
  });

  it('matches official FIRST CVSS v3.1 reference examples', () => {
    const maxCrit = scoreVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
    assert.equal(maxCrit.score, 10.0);
    assert.equal(maxCrit.severity, 'Critical');

    const rce = scoreVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    assert.equal(rce.score, 9.8);
    assert.equal(rce.severity, 'Critical');

    const heartbleed = scoreVector31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
    assert.equal(heartbleed.score, 7.5);
    assert.equal(heartbleed.severity, 'High');

    const sqli = scoreVector31('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N');
    assert.equal(sqli.score, 5.4);
    assert.equal(sqli.severity, 'Medium');

    const traversal = scoreVector31('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N');
    assert.equal(traversal.score, 6.5);
    assert.equal(traversal.severity, 'Medium');
  });

  it('computes Temporal and Environmental scores correctly', () => {
    const temp = scoreVector31(
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C'
    );
    assert.equal(temp.baseScore, 9.8);
    assert.equal(temp.temporalScore, 8.8);
    assert.equal(temp.score, 8.8);
    assert.equal(temp.severity, 'High');

    const env = scoreVector31(
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L/MAV:L/MS:C'
    );
    assert.equal(env.baseScore, 9.8);
    assert.equal(env.environmentalScore, env.score);
    assert.ok(env.score < 9.8);
  });
});
