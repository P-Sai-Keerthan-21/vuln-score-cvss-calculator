import {
  Cvss31Metrics,
  Cvss40Metrics,
  CvssVersion,
  OrganizationalRiskContext,
  VulnerabilityCategory,
} from '../types/cvss';
import { DEFAULT_CVSS40_METRICS } from '../engine/cvss40Engine';
import { DEFAULT_CVSS31_METRICS } from '../engine/cvss31Engine';

export interface SampleVulnerability {
  id: string;
  title: string;
  category: VulnerabilityCategory;
  cvssVersion: CvssVersion;
  affectedProduct: string;
  affectedVersion: string;
  description: string;
  notes: string;
  referenceLabel: string;
  metrics40?: Cvss40Metrics;
  metrics31?: Cvss31Metrics;
  riskContext: OrganizationalRiskContext;
}

export const DEFAULT_RISK_CONTEXT: OrganizationalRiskContext = {
  assetCriticality: 'Not Assessed',
  businessImpact: 'Not Assessed',
  internetExposure: 'Not Assessed',
  exploitCodeAvailability: 'Not Assessed',
  activeExploitationStatus: 'Not Assessed',
  existingSecurityControls: '',
};

export const SAMPLE_VULNERABILITIES: SampleVulnerability[] = [
  {
    id: 'sample-sqli',
    title: 'Parameterized Query Bypass / SQL Injection',
    category: 'Injection',
    cvssVersion: '4.0',
    affectedProduct: 'Web Inventory Portal (Illustrative Lab Scenario)',
    affectedVersion: 'v2.4.x',
    description:
      'Unsanitized user input in a search query parameter is concatenated directly into backend SQL statements, enabling arbitrary database read and modification under specific query conditions.',
    notes:
      'Aligned with FIRST CVSS v4.0 SQL Injection vector pattern (AT:P/UI:P/VC:H/VI:H/VA:H). Illustrative scenario — no CVE assigned.',
    referenceLabel: 'FIRST v4.0 Reference Pattern (Base 7.7 High)',
    metrics40: {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'P',
      PR: 'N',
      UI: 'P',
      VC: 'H',
      VI: 'H',
      VA: 'H',
      SC: 'N',
      SI: 'N',
      SA: 'N',
    },
    riskContext: {
      assetCriticality: 'High',
      businessImpact: 'Significant',
      internetExposure: 'Internet-Facing',
      exploitCodeAvailability: 'PoC Available',
      activeExploitationStatus: 'No Known Exploitation',
      existingSecurityControls: 'WAF in logging mode; database runs under application service role.',
    },
  },
  {
    id: 'sample-xss',
    title: 'Stored Cross-Site Scripting (XSS) in Comment Field',
    category: 'Cross-Site Scripting',
    cvssVersion: '4.0',
    affectedProduct: 'Collaborative Portal (Illustrative Lab Scenario)',
    affectedVersion: 'v4.1.0',
    description:
      'Persistent HTML/script payload stored in a shared dashboard comment renders without output encoding, executing arbitrary JavaScript in victims’ browsers upon interaction.',
    notes:
      'Demonstrates CVSS v4.0 Subsequent System impact (SC:L/SI:L) representing browser context compromise. Illustrative scenario.',
    referenceLabel: 'FIRST v4.0 Stored XSS Pattern (Base 5.1 Medium)',
    metrics40: {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'A',
      VC: 'L',
      VI: 'L',
      VA: 'N',
      SC: 'L',
      SI: 'L',
      SA: 'N',
    },
    riskContext: {
      assetCriticality: 'Medium',
      businessImpact: 'Moderate',
      internetExposure: 'Internet-Facing',
      exploitCodeAvailability: 'PoC Available',
      activeExploitationStatus: 'No Known Exploitation',
      existingSecurityControls: 'HttpOnly session cookies enabled; CSP partially permissive.',
    },
  },
  {
    id: 'sample-rce',
    title: 'Unauthenticated Remote Code Execution via Deserialization',
    category: 'Remote Code Execution',
    cvssVersion: '4.0',
    affectedProduct: 'Enterprise Message Broker (Illustrative Lab Scenario)',
    affectedVersion: 'v3.0 – v3.2',
    description:
      'Unsafe object deserialization on an exposed TCP listener allows an unauthenticated remote attacker to execute arbitrary OS commands with full host compromise.',
    notes:
      'Full vulnerable system CIA compromise without subsequent system propagation. Illustrative scenario.',
    referenceLabel: 'FIRST v4.0 RCE Pattern (Base 9.3 Critical)',
    metrics40: {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'N',
      VC: 'H',
      VI: 'H',
      VA: 'H',
      SC: 'N',
      SI: 'N',
      SA: 'N',
    },
    riskContext: {
      assetCriticality: 'Mission Critical',
      businessImpact: 'Severe',
      internetExposure: 'Internet-Facing',
      exploitCodeAvailability: 'Weaponized / Public',
      activeExploitationStatus: 'Targeted / Observed',
      existingSecurityControls: 'Host firewall allows port 8443 from external partners.',
    },
  },
  {
    id: 'sample-auth-bypass',
    title: 'JWT Signature Validation Authentication Bypass',
    category: 'Authentication & Access',
    cvssVersion: '4.0',
    affectedProduct: 'Identity API Gateway (Illustrative Lab Scenario)',
    affectedVersion: 'v1.8.2',
    description:
      'Improper verification of JWT algorithm headers permits forging administrative bearer tokens over the network without valid credentials.',
    notes:
      'Impacts downstream API services via forged identity claims (SC:H/SI:H). Illustrative scenario.',
    referenceLabel: 'High-Impact Auth Bypass Pattern (Base 9.3+ Critical)',
    metrics40: {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'N',
      VC: 'H',
      VI: 'H',
      VA: 'N',
      SC: 'H',
      SI: 'H',
      SA: 'N',
    },
    riskContext: {
      assetCriticality: 'Mission Critical',
      businessImpact: 'Severe',
      internetExposure: 'Internet-Facing',
      exploitCodeAvailability: 'PoC Available',
      activeExploitationStatus: 'No Known Exploitation',
      existingSecurityControls: 'mTLS enforced for internal microservices; gateway exposed externally.',
    },
  },
  {
    id: 'sample-dos',
    title: 'Regular Expression Denial of Service (ReDoS) in Parser',
    category: 'Denial of Service',
    cvssVersion: '4.0',
    affectedProduct: 'Document Ingestion Engine (Illustrative Lab Scenario)',
    affectedVersion: 'v5.0.1',
    description:
      'Catastrophic backtracking in an unauthenticated file metadata parser allows crafted payloads to exhaust CPU workers and render the service unavailable.',
    notes:
      'Pure availability impact on the vulnerable service (VA:H, VC:N, VI:N). Illustrative scenario.',
    referenceLabel: 'Network DoS Pattern (Base 8.7 High)',
    metrics40: {
      ...DEFAULT_CVSS40_METRICS,
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'N',
      UI: 'N',
      VC: 'N',
      VI: 'N',
      VA: 'H',
      SC: 'N',
      SI: 'N',
      SA: 'N',
    },
    riskContext: {
      assetCriticality: 'Medium',
      businessImpact: 'Moderate',
      internetExposure: 'VPN / Partner',
      exploitCodeAvailability: 'PoC Available',
      activeExploitationStatus: 'No Known Exploitation',
      existingSecurityControls: 'Kubernetes horizontal pod autoscaler and request timeouts configured.',
    },
  },
  {
    id: 'sample-path-traversal',
    title: 'Authenticated Arbitrary File Read via Path Traversal',
    category: 'Path Traversal',
    cvssVersion: '3.1',
    affectedProduct: 'Legacy Report Export Service (Illustrative Lab Scenario)',
    affectedVersion: 'v1.2',
    description:
      'Insufficient canonicalization of template filename parameters allows an authenticated low-privilege user to traverse directories and read sensitive host configuration files.',
    notes:
      'Demonstrates CVSS v3.1 scoring with PR:L and Confidentiality-only High impact (Base 6.5 Medium). Illustrative scenario.',
    referenceLabel: 'CVSS v3.1 Reference Pattern (Base 6.5 Medium)',
    metrics31: {
      ...DEFAULT_CVSS31_METRICS,
      AV: 'N',
      AC: 'L',
      PR: 'L',
      UI: 'N',
      S: 'U',
      C: 'H',
      I: 'N',
      A: 'N',
    },
    riskContext: {
      assetCriticality: 'High',
      businessImpact: 'Significant',
      internetExposure: 'Internal Only',
      exploitCodeAvailability: 'None Known',
      activeExploitationStatus: 'No Known Exploitation',
      existingSecurityControls: 'Service runs inside restricted chroot container.',
    },
  },
];
