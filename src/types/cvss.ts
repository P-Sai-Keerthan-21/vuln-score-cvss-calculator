export type CvssVersion = '4.0' | '3.1';

export type SeverityRating = 'None' | 'Low' | 'Medium' | 'High' | 'Critical';

export type Cvss40Nomenclature = 'CVSS-B' | 'CVSS-BT' | 'CVSS-BE' | 'CVSS-BTE';

export interface Cvss40Metrics {
  // Base (Mandatory)
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  AT: 'N' | 'P';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'P' | 'A';
  VC: 'H' | 'L' | 'N';
  VI: 'H' | 'L' | 'N';
  VA: 'H' | 'L' | 'N';
  SC: 'H' | 'L' | 'N';
  SI: 'H' | 'L' | 'N';
  SA: 'H' | 'L' | 'N';

  // Threat (Optional)
  E: 'X' | 'A' | 'P' | 'U';

  // Environmental (Optional)
  CR: 'X' | 'H' | 'M' | 'L';
  IR: 'X' | 'H' | 'M' | 'L';
  AR: 'X' | 'H' | 'M' | 'L';
  MAV: 'X' | 'N' | 'A' | 'L' | 'P';
  MAC: 'X' | 'L' | 'H';
  MAT: 'X' | 'N' | 'P';
  MPR: 'X' | 'N' | 'L' | 'H';
  MUI: 'X' | 'N' | 'P' | 'A';
  MVC: 'X' | 'H' | 'L' | 'N';
  MVI: 'X' | 'H' | 'L' | 'N';
  MVA: 'X' | 'H' | 'L' | 'N';
  MSC: 'X' | 'H' | 'L' | 'N';
  MSI: 'X' | 'S' | 'H' | 'L' | 'N';
  MSA: 'X' | 'S' | 'H' | 'L' | 'N';

  // Supplemental (Optional, non-scoring)
  S: 'X' | 'N' | 'P';
  AU: 'X' | 'N' | 'Y';
  R: 'X' | 'A' | 'U' | 'I';
  V: 'X' | 'D' | 'C';
  RE: 'X' | 'L' | 'M' | 'H';
  U: 'X' | 'Clear' | 'Green' | 'Amber' | 'Red';
}

export interface Cvss31Metrics {
  // Base (Mandatory)
  AV: 'N' | 'A' | 'L' | 'P';
  AC: 'L' | 'H';
  PR: 'N' | 'L' | 'H';
  UI: 'N' | 'R';
  S: 'U' | 'C';
  C: 'H' | 'L' | 'N';
  I: 'H' | 'L' | 'N';
  A: 'H' | 'L' | 'N';

  // Temporal (Optional)
  E: 'X' | 'U' | 'P' | 'F' | 'H';
  RL: 'X' | 'O' | 'T' | 'W' | 'U';
  RC: 'X' | 'U' | 'R' | 'C';

  // Environmental (Optional)
  CR: 'X' | 'L' | 'M' | 'H';
  IR: 'X' | 'L' | 'M' | 'H';
  AR: 'X' | 'L' | 'M' | 'H';
  MAV: 'X' | 'N' | 'A' | 'L' | 'P';
  MAC: 'X' | 'L' | 'H';
  MPR: 'X' | 'N' | 'L' | 'H';
  MUI: 'X' | 'N' | 'R';
  MS: 'X' | 'U' | 'C';
  MC: 'X' | 'H' | 'L' | 'N';
  MI: 'X' | 'H' | 'L' | 'N';
  MA: 'X' | 'H' | 'L' | 'N';
}

export interface CvssScoreResult {
  version: CvssVersion;
  score: number;
  severity: SeverityRating;
  vectorString: string;
  nomenclature: string;
  metricGroupsConsidered: string[];
  baseScore: number;
  // v4.0 specific
  macroVector?: string;
  // v3.1 specific
  temporalScore?: number;
  environmentalScore?: number;
  impactSubScore?: number;
  exploitabilitySubScore?: number;
}

export type VulnerabilityCategory =
  | 'Injection'
  | 'Cross-Site Scripting'
  | 'Remote Code Execution'
  | 'Authentication & Access'
  | 'Denial of Service'
  | 'Path Traversal'
  | 'Cryptographic & Config'
  | 'Other';

export type AssessmentStatus = 'Open' | 'In Review' | 'Mitigated' | 'Accepted';

export interface VulnerabilityInfo {
  name: string;
  cveId: string;
  affectedProduct: string;
  affectedVersion: string;
  description: string;
  discoveryDate: string;
  notes: string;
  category: VulnerabilityCategory;
  status: AssessmentStatus;
}

export type RiskLevel = 'Not Assessed' | 'Low' | 'Moderate' | 'High' | 'Critical';

export interface OrganizationalRiskContext {
  assetCriticality: 'Not Assessed' | 'Low' | 'Medium' | 'High' | 'Mission Critical';
  businessImpact: 'Not Assessed' | 'Minimal' | 'Moderate' | 'Significant' | 'Severe';
  internetExposure: 'Not Assessed' | 'Internal Only' | 'VPN / Partner' | 'Internet-Facing';
  exploitCodeAvailability: 'Not Assessed' | 'None Known' | 'PoC Available' | 'Weaponized / Public';
  activeExploitationStatus: 'Not Assessed' | 'No Known Exploitation' | 'Targeted / Observed' | 'Widespread / CISA KEV';
  existingSecurityControls: string;
}

export interface AssessmentRecord {
  id: string;
  cvssVersion: CvssVersion;
  vulnerabilityInfo: VulnerabilityInfo;
  metrics40?: Cvss40Metrics;
  metrics31?: Cvss31Metrics;
  result: CvssScoreResult;
  riskContext: OrganizationalRiskContext;
  createdAt: string;
  updatedAt: string;
}

export interface AppSettings {
  theme: 'light' | 'dark';
  defaultCvssVersion: CvssVersion;
  assessorName: string;
  organizationName: string;
  courseLabel: string;
}

export type NavigationTab =
  | 'dashboard'
  | 'calculator'
  | 'analysis'
  | 'history'
  | 'reports'
  | 'guide'
  | 'settings';
