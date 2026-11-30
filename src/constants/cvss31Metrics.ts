import { Cvss31Metrics } from '../types/cvss';
import { MetricDefinition } from './cvss40Metrics';

export interface Cvss31MetricDefinition extends Omit<MetricDefinition<keyof Cvss31Metrics>, 'group'> {
  group: 'Base Exploitability' | 'Base Scope & Impact' | 'Temporal' | 'Security Requirements' | 'Modified Base';
}

export const CVSS31_METRIC_DEFINITIONS: Cvss31MetricDefinition[] = [
  {
    key: 'AV',
    name: 'Attack Vector',
    group: 'Base Exploitability',
    description: 'Context by which vulnerability exploitation is possible.',
    options: [
      { value: 'N', label: 'Network (N)', description: 'Remotely exploitable over a Layer 3+ network.' },
      { value: 'A', label: 'Adjacent (A)', description: 'Requires access to the local collision/broadcast domain or adjacent subnet.' },
      { value: 'L', label: 'Local (L)', description: 'Requires local shell/console access or local user execution.' },
      { value: 'P', label: 'Physical (P)', description: 'Requires physical access to the target hardware.' },
    ],
  },
  {
    key: 'AC',
    name: 'Attack Complexity',
    group: 'Base Exploitability',
    description: 'Conditions beyond the attacker’s control required for successful exploitation.',
    options: [
      { value: 'L', label: 'Low (L)', description: 'Specialized access conditions do not exist; repeatable at will.' },
      { value: 'H', label: 'High (H)', description: 'Requires winning a race condition, gathering target-specific secrets, or overcoming mitigations.' },
    ],
  },
  {
    key: 'PR',
    name: 'Privileges Required',
    group: 'Base Exploitability',
    description: 'Level of privileges required prior to exploiting the vulnerability.',
    options: [
      { value: 'N', label: 'None (N)', description: 'Unauthenticated attacker requires zero privileges.' },
      { value: 'L', label: 'Low (L)', description: 'Basic user account privileges required.' },
      { value: 'H', label: 'High (H)', description: 'Administrative or system-level privileges required.' },
    ],
  },
  {
    key: 'UI',
    name: 'User Interaction',
    group: 'Base Exploitability',
    description: 'Whether a user other than the attacker must participate.',
    options: [
      { value: 'N', label: 'None (N)', description: 'Exploitable without any user action.' },
      { value: 'R', label: 'Required (R)', description: 'Requires a user to take an action (e.g., visit link, open file).' },
    ],
  },
  {
    key: 'S',
    name: 'Scope',
    group: 'Base Scope & Impact',
    description: 'Whether a vulnerability in one component impacts resources managed by a different security authority.',
    options: [
      { value: 'U', label: 'Unchanged (U)', description: 'Impact is confined to the vulnerable component’s security scope.' },
      { value: 'C', label: 'Changed (C)', description: 'Exploitation crosses a security boundary into another component (e.g., XSS in browser, VM escape).' },
    ],
  },
  {
    key: 'C',
    name: 'Confidentiality',
    group: 'Base Scope & Impact',
    description: 'Impact to the confidentiality of information resources.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of confidentiality across the impacted scope.' },
      { value: 'L', label: 'Low (L)', description: 'Restricted or partial disclosure of information.' },
      { value: 'N', label: 'None (N)', description: 'No loss of confidentiality.' },
    ],
  },
  {
    key: 'I',
    name: 'Integrity',
    group: 'Base Scope & Impact',
    description: 'Impact to the integrity of information or system state.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of integrity; arbitrary file/data modification.' },
      { value: 'L', label: 'Low (L)', description: 'Limited ability to modify data or files.' },
      { value: 'N', label: 'None (N)', description: 'No loss of integrity.' },
    ],
  },
  {
    key: 'A',
    name: 'Availability',
    group: 'Base Scope & Impact',
    description: 'Impact to the availability of the impacted component.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of availability; persistent denial of service.' },
      { value: 'L', label: 'Low (L)', description: 'Reduced performance or intermittent service interruption.' },
      { value: 'N', label: 'None (N)', description: 'No loss of availability.' },
    ],
  },

  // Temporal
  {
    key: 'E',
    name: 'Exploit Code Maturity',
    group: 'Temporal',
    description: 'Current state of exploit techniques or publicly available code.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'No adjustment to Base score (1.00).' },
      { value: 'U', label: 'Unproven (U)', description: 'No exploit code available, or purely theoretical (0.91).' },
      { value: 'P', label: 'Proof-of-Concept (P)', description: 'PoC exists but is not practical for most targets (0.94).' },
      { value: 'F', label: 'Functional (F)', description: 'Functional exploit code exists and works reliably (0.97).' },
      { value: 'H', label: 'High (H)', description: 'Weaponized, autonomous, or widely deployed exploit (1.00).' },
    ],
  },
  {
    key: 'RL',
    name: 'Remediation Level',
    group: 'Temporal',
    description: 'Availability of official fixes, workarounds, or patches.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'No adjustment to Base score (1.00).' },
      { value: 'O', label: 'Official Fix (O)', description: 'Complete vendor patch or upgrade is available (0.95).' },
      { value: 'T', label: 'Temporary Fix (T)', description: 'Official but temporary hotfix or mitigation is available (0.96).' },
      { value: 'W', label: 'Workaround (W)', description: 'Unofficial configuration workaround is available (0.97).' },
      { value: 'U', label: 'Unavailable (U)', description: 'No fix or workaround exists (1.00).' },
    ],
  },
  {
    key: 'RC',
    name: 'Report Confidence',
    group: 'Temporal',
    description: 'Degree of confidence in the existence and technical details of the vulnerability.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'No adjustment to Base score (1.00).' },
      { value: 'U', label: 'Unknown (U)', description: 'Unverified report or conflicting information (0.92).' },
      { value: 'R', label: 'Reasonable (R)', description: 'Significant details published or reproducible by researchers (0.96).' },
      { value: 'C', label: 'Confirmed (C)', description: 'Confirmed by vendor or repeatable PoC (1.00).' },
    ],
  },

  // Security Requirements
  {
    key: 'CR',
    name: 'Confidentiality Requirement',
    group: 'Security Requirements',
    description: 'Relative importance of data confidentiality for the target asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Default Medium weighting (1.0).' },
      { value: 'L', label: 'Low (L)', description: 'Low organizational confidentiality impact (0.5).' },
      { value: 'M', label: 'Medium (M)', description: 'Standard organizational confidentiality impact (1.0).' },
      { value: 'H', label: 'High (H)', description: 'Critical organizational confidentiality impact (1.5).' },
    ],
  },
  {
    key: 'IR',
    name: 'Integrity Requirement',
    group: 'Security Requirements',
    description: 'Relative importance of data integrity for the target asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Default Medium weighting (1.0).' },
      { value: 'L', label: 'Low (L)', description: 'Low organizational integrity impact (0.5).' },
      { value: 'M', label: 'Medium (M)', description: 'Standard organizational integrity impact (1.0).' },
      { value: 'H', label: 'High (H)', description: 'Critical organizational integrity impact (1.5).' },
    ],
  },
  {
    key: 'AR',
    name: 'Availability Requirement',
    group: 'Security Requirements',
    description: 'Relative importance of system availability for the target asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Default Medium weighting (1.0).' },
      { value: 'L', label: 'Low (L)', description: 'Low organizational availability impact (0.5).' },
      { value: 'M', label: 'Medium (M)', description: 'Standard organizational availability impact (1.0).' },
      { value: 'H', label: 'High (H)', description: 'Critical organizational availability impact (1.5).' },
    ],
  },

  // Modified Base
  {
    key: 'MAV',
    name: 'Modified Attack Vector',
    group: 'Modified Base',
    description: 'Overrides Base Attack Vector based on environmental network controls.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base AV.' },
      { value: 'N', label: 'Network (N)', description: 'Network reachable.' },
      { value: 'A', label: 'Adjacent (A)', description: 'Adjacent segment only.' },
      { value: 'L', label: 'Local (L)', description: 'Local access only.' },
      { value: 'P', label: 'Physical (P)', description: 'Physical access only.' },
    ],
  },
  {
    key: 'MAC',
    name: 'Modified Attack Complexity',
    group: 'Modified Base',
    description: 'Overrides Base Attack Complexity based on local hardening.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base AC.' },
      { value: 'L', label: 'Low (L)', description: 'Low complexity.' },
      { value: 'H', label: 'High (H)', description: 'High complexity.' },
    ],
  },
  {
    key: 'MPR',
    name: 'Modified Privileges Required',
    group: 'Modified Base',
    description: 'Overrides Base Privileges Required in the local environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base PR.' },
      { value: 'N', label: 'None (N)', description: 'None required.' },
      { value: 'L', label: 'Low (L)', description: 'Low privileges required.' },
      { value: 'H', label: 'High (H)', description: 'High privileges required.' },
    ],
  },
  {
    key: 'MUI',
    name: 'Modified User Interaction',
    group: 'Modified Base',
    description: 'Overrides Base User Interaction in the local environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base UI.' },
      { value: 'N', label: 'None (N)', description: 'No user interaction.' },
      { value: 'R', label: 'Required (R)', description: 'User interaction required.' },
    ],
  },
  {
    key: 'MS',
    name: 'Modified Scope',
    group: 'Modified Base',
    description: 'Overrides Base Scope in the local environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base Scope.' },
      { value: 'U', label: 'Unchanged (U)', description: 'Scope unchanged.' },
      { value: 'C', label: 'Changed (C)', description: 'Scope changed.' },
    ],
  },
  {
    key: 'MC',
    name: 'Modified Confidentiality',
    group: 'Modified Base',
    description: 'Overrides Base Confidentiality impact.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base C.' },
      { value: 'H', label: 'High (H)', description: 'High confidentiality impact.' },
      { value: 'L', label: 'Low (L)', description: 'Low confidentiality impact.' },
      { value: 'N', label: 'None (N)', description: 'No confidentiality impact.' },
    ],
  },
  {
    key: 'MI',
    name: 'Modified Integrity',
    group: 'Modified Base',
    description: 'Overrides Base Integrity impact.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base I.' },
      { value: 'H', label: 'High (H)', description: 'High integrity impact.' },
      { value: 'L', label: 'Low (L)', description: 'Low integrity impact.' },
      { value: 'N', label: 'None (N)', description: 'No integrity impact.' },
    ],
  },
  {
    key: 'MA',
    name: 'Modified Availability',
    group: 'Modified Base',
    description: 'Overrides Base Availability impact.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base A.' },
      { value: 'H', label: 'High (H)', description: 'High availability impact.' },
      { value: 'L', label: 'Low (L)', description: 'Low availability impact.' },
      { value: 'N', label: 'None (N)', description: 'No availability impact.' },
    ],
  },
];
