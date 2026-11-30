import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateCvss40Score,
  DEFAULT_CVSS40_METRICS,
  generateCvss40VectorString,
} from '../src/engine/cvss40Engine';
import { parseCvssVector } from '../src/engine/vectorParser';

function scoreVector40(vector: string) {
  const parsed = parseCvssVector(vector);
  if (!parsed.ok || !parsed.metrics40) {
    throw new Error(`Failed to parse vector ${vector}: ${!parsed.ok ? parsed.error : ''}`);
  }
  return calculateCvss40Score(parsed.metrics40);
}

describe('CVSS v4.0 Scoring Engine', () => {
  it('scores default no-impact metrics as 0.0 (None)', () => {
    const res = calculateCvss40Score(DEFAULT_CVSS40_METRICS);
    assert.equal(res.score, 0.0);
    assert.equal(res.severity, 'None');
    assert.equal(res.nomenclature, 'CVSS-B');
    assert.equal(
      res.vectorString,
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'
    );
  });

  it('matches official FIRST CVSS v4.0 scores across benchmark vectors', () => {
    const maxCrit = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'
    );
    assert.equal(maxCrit.score, 10.0);
    assert.equal(maxCrit.severity, 'Critical');

    const rce = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    );
    assert.equal(rce.score, 9.3);
    assert.equal(rce.severity, 'Critical');

    const sqli = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    );
    assert.equal(sqli.score, 7.7);
    assert.equal(sqli.severity, 'High');

    const xss = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N'
    );
    assert.equal(xss.score, 5.1);
    assert.equal(xss.severity, 'Medium');

    const dos = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N'
    );
    assert.equal(dos.score, 8.7);
    assert.equal(dos.severity, 'High');

    const low = scoreVector40(
      'CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'
    );
    assert.equal(low.score, 1.0);
    assert.equal(low.macroVector, '212201');
    assert.equal(low.severity, 'Low');

    const minLow = scoreVector40(
      'CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L'
    );
    assert.equal(minLow.score, 0.1);
    assert.equal(minLow.macroVector, '212221');
    assert.equal(minLow.severity, 'Low');

    const authBypass = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N'
    );
    assert.equal(authBypass.score, 9.9);
    assert.equal(authBypass.macroVector, '000100');

    const localPriv = scoreVector40(
      'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    );
    assert.equal(localPriv.score, 8.5);
    assert.equal(localPriv.macroVector, '100200');

    const adjSafety = scoreVector40(
      'CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:P/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:P/CR:M/IR:M/AR:H/MSI:S'
    );
    assert.equal(adjSafety.score, 2.1);
    assert.equal(adjSafety.macroVector, '212011');
    assert.equal(adjSafety.nomenclature, 'CVSS-BTE');
  });

  it('adjusts score and nomenclature for Threat (E) and Environmental metrics', () => {
    const base = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    );
    const threatUnreported = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U'
    );
    assert.equal(threatUnreported.nomenclature, 'CVSS-BT');
    assert.equal(threatUnreported.baseScore, 9.3);
    assert.ok(threatUnreported.score < base.score);

    const envMitigated = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L/MAV:L'
    );
    assert.equal(envMitigated.nomenclature, 'CVSS-BE');
    assert.ok(envMitigated.score < base.score);

    const safety = scoreVector40(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MSI:S'
    );
    assert.equal(safety.nomenclature, 'CVSS-BTE');
    assert.ok(safety.score >= 9.0);
  });

  it('guarantees Supplemental metrics do not alter the CVSS v4.0 numeric score', () => {
    const base = calculateCvss40Score({
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'N',
      VC: 'H',
      VI: 'L',
      VA: 'N',
    });

    const withSupplemental = calculateCvss40Score({
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'N',
      VC: 'H',
      VI: 'L',
      VA: 'N',
      S: 'P',
      AU: 'Y',
      R: 'I',
      V: 'C',
      RE: 'H',
      U: 'Red',
    });

    assert.equal(withSupplemental.score, base.score);
    assert.equal(withSupplemental.severity, base.severity);
    assert.equal(withSupplemental.nomenclature, 'CVSS-B');
    assert.ok(!generateCvss40VectorString(DEFAULT_CVSS40_METRICS).includes('/S:'));
    assert.ok(withSupplemental.vectorString.includes('/S:P/AU:Y/R:I/V:C/RE:H/U:Red'));
  });
});
