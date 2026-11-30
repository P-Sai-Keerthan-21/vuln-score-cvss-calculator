import { AssessmentRecord } from '../types/cvss';
import { generateVulnerabilityAnalysis } from '../engine/vulnerabilityAnalysis';

export function buildAssessmentTextSummary(record: AssessmentRecord): string {
  const analysis = generateVulnerabilityAnalysis(
    record.cvssVersion,
    record.result,
    record.metrics40,
    record.metrics31,
    record.riskContext
  );

  const lines: string[] = [
    '============================================================',
    'VULN//SCORE — CVSS VULNERABILITY ASSESSMENT REPORT',
    '============================================================',
    `Assessment ID     : ${record.id}`,
    `Assessment Date   : ${new Date(record.updatedAt).toLocaleString()}`,
    `CVSS Standard     : CVSS v${record.cvssVersion} (${record.result.nomenclature})`,
    `Final Score       : ${record.result.score.toFixed(1)} / 10.0 (${record.result.severity.toUpperCase()})`,
    `Base Score        : ${record.result.baseScore.toFixed(1)}`,
    `Vector String     : ${record.result.vectorString}`,
    '',
    '--- VULNERABILITY DETAILS ---',
    `Name              : ${record.vulnerabilityInfo.name || 'Untitled Assessment'}`,
    `CVE ID            : ${record.vulnerabilityInfo.cveId || 'Not Assigned'}`,
    `Category          : ${record.vulnerabilityInfo.category}`,
    `Status            : ${record.vulnerabilityInfo.status}`,
    `Affected Product  : ${record.vulnerabilityInfo.affectedProduct || 'N/A'} ${record.vulnerabilityInfo.affectedVersion || ''}`.trim(),
    `Discovery Date    : ${record.vulnerabilityInfo.discoveryDate || 'N/A'}`,
    `Description       : ${record.vulnerabilityInfo.description || 'N/A'}`,
    `Notes             : ${record.vulnerabilityInfo.notes || 'N/A'}`,
    '',
    '--- EXPLOITABILITY ANALYSIS ---',
    ...analysis.exploitabilityPoints.map((p) => `- ${p}`),
    '',
    '--- IMPACT ANALYSIS ---',
    ...analysis.impactPoints.map((p) => `- ${p}`),
    '',
    '--- SEVERITY EXPLANATION ---',
    analysis.severityExplanation,
    '',
    '--- ORGANIZATIONAL RISK CONTEXT (SUPPLEMENTARY) ---',
    `Asset Criticality : ${record.riskContext.assetCriticality}`,
    `Business Impact   : ${record.riskContext.businessImpact}`,
    `Internet Exposure : ${record.riskContext.internetExposure}`,
    `Exploit Code      : ${record.riskContext.exploitCodeAvailability}`,
    `Active Exploit    : ${record.riskContext.activeExploitationStatus}`,
    `Existing Controls : ${record.riskContext.existingSecurityControls || 'None documented'}`,
    '',
    '--- REMEDIATION RECOMMENDATIONS ---',
    ...analysis.recommendations.map((r, i) => `${i + 1}. ${r}`),
    '============================================================',
  ];

  return lines.join('\n');
}

export function exportAssessmentJson(record: AssessmentRecord): void {
  const blob = new Blob([JSON.stringify(record, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${record.id}_${(record.vulnerabilityInfo.name || 'assessment').replace(/[^a-z0-9_-]+/gi, '_')}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
