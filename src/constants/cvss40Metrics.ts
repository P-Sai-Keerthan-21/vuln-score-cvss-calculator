import { Cvss40Metrics } from '../types/cvss';

export interface MetricOptionMeta {
  value: string;
  label: string;
  description: string;
}

export interface MetricDefinition<K extends string = string> {
  key: K;
  name: string;
  group: 'Exploitability' | 'Vulnerable System Impact' | 'Subsequent System Impact' | 'Threat' | 'Security Requirements' | 'Modified Base' | 'Supplemental';
  description: string;
  options: MetricOptionMeta[];
}

export const CVSS40_METRIC_DEFINITIONS: MetricDefinition<keyof Cvss40Metrics>[] = [
  // Exploitability
  {
    key: 'AV',
    name: 'Attack Vector',
    group: 'Exploitability',
    description: 'Context by which vulnerability exploitation is possible. Remote access scores higher.',
    options: [
      { value: 'N', label: 'Network (N)', description: 'Exploitable remotely across Layer 3+ networks (e.g., over the Internet).' },
      { value: 'A', label: 'Adjacent (A)', description: 'Attack requires access to the same shared physical or logical network (e.g., local subnet, Bluetooth, Wi-Fi).' },
      { value: 'L', label: 'Local (L)', description: 'Attacker requires local shell access, local session, or tricks a local user into opening a file.' },
      { value: 'P', label: 'Physical (P)', description: 'Requires physical access or touch manipulation of the vulnerable hardware or peripheral.' },
    ],
  },
  {
    key: 'AC',
    name: 'Attack Complexity',
    group: 'Exploitability',
    description: 'Conditions beyond the attacker’s control that must exist to exploit the vulnerability.',
    options: [
      { value: 'L', label: 'Low (L)', description: 'No specialized deployment conditions or evasion of built-in security mitigations required; repeatable at will.' },
      { value: 'H', label: 'High (H)', description: 'Attacker must overcome target-specific protections (ASLR, stack cookies, etc.) or invest significant preparation.' },
    ],
  },
  {
    key: 'AT',
    name: 'Attack Requirements',
    group: 'Exploitability',
    description: 'Prerequisite deployment and execution conditions of the vulnerable system enabling an attack.',
    options: [
      { value: 'N', label: 'None (N)', description: 'No specific preconditions or race windows are needed for successful exploitation.' },
      { value: 'P', label: 'Present (P)', description: 'Success depends on deployment/execution conditions such as a narrow race condition or non-default configuration.' },
    ],
  },
  {
    key: 'PR',
    name: 'Privileges Required',
    group: 'Exploitability',
    description: 'Level of privileges an attacker must possess before successfully exploiting the vulnerability.',
    options: [
      { value: 'N', label: 'None (N)', description: 'Unauthenticated attacker requires zero prior privileges or credentials.' },
      { value: 'L', label: 'Low (L)', description: 'Requires basic non-administrative user privileges affecting limited settings or files.' },
      { value: 'H', label: 'High (H)', description: 'Requires administrative or elevated privileges controlling the vulnerable component.' },
    ],
  },
  {
    key: 'UI',
    name: 'User Interaction',
    group: 'Exploitability',
    description: 'Requirement for a human user, other than the attacker, to participate in the compromise.',
    options: [
      { value: 'N', label: 'None (N)', description: 'Fully automated or unattended exploitation without user involvement.' },
      { value: 'P', label: 'Passive (P)', description: 'User performs normal benign activity (e.g., viewing a page or opening an email preview) without security warnings.' },
      { value: 'A', label: 'Active (A)', description: 'User must take explicit, deliberate action (e.g., clicking through warnings, uploading or executing a file).' },
    ],
  },

  // Vulnerable System Impact
  {
    key: 'VC',
    name: 'Vulnerable System Confidentiality',
    group: 'Vulnerable System Impact',
    description: 'Impact to confidentiality of information managed by the vulnerable component itself.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of confidentiality; all or critical protected resources (keys, passwords, PII) can be read.' },
      { value: 'L', label: 'Low (L)', description: 'Restricted or partial disclosure where the attacker cannot control what or how much data is read.' },
      { value: 'N', label: 'None (N)', description: 'No confidentiality loss on the vulnerable system.' },
    ],
  },
  {
    key: 'VI',
    name: 'Vulnerable System Integrity',
    group: 'Vulnerable System Impact',
    description: 'Impact to integrity (trustworthiness and veracity) of the vulnerable component.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of integrity; attacker can modify arbitrary files or state on the vulnerable system.' },
      { value: 'L', label: 'Low (L)', description: 'Modification is possible but limited in scope or impact on the vulnerable system.' },
      { value: 'N', label: 'None (N)', description: 'No integrity loss on the vulnerable system.' },
    ],
  },
  {
    key: 'VA',
    name: 'Vulnerable System Availability',
    group: 'Vulnerable System Impact',
    description: 'Impact to availability (accessibility and uptime) of the vulnerable component.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total loss of availability; sustained shutdown or resource exhaustion of the vulnerable component.' },
      { value: 'L', label: 'Low (L)', description: 'Reduced performance or intermittent service interruptions on the vulnerable component.' },
      { value: 'N', label: 'None (N)', description: 'No availability impact on the vulnerable system.' },
    ],
  },

  // Subsequent System Impact
  {
    key: 'SC',
    name: 'Subsequent System Confidentiality',
    group: 'Subsequent System Impact',
    description: 'Impact to confidentiality of systems downstream or outside the vulnerable component’s security boundary.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total confidentiality compromise of connected subsequent systems (e.g., hypervisor host, downstream databases, browsers).' },
      { value: 'L', label: 'Low (L)', description: 'Limited confidentiality disclosure across subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No confidentiality impact on subsequent systems.' },
    ],
  },
  {
    key: 'SI',
    name: 'Subsequent System Integrity',
    group: 'Subsequent System Impact',
    description: 'Impact to integrity of systems downstream or outside the vulnerable component’s security boundary.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total integrity compromise on subsequent systems (e.g., DOM manipulation, lateral write access).' },
      { value: 'L', label: 'Low (L)', description: 'Limited integrity modification on subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No integrity impact on subsequent systems.' },
    ],
  },
  {
    key: 'SA',
    name: 'Subsequent System Availability',
    group: 'Subsequent System Impact',
    description: 'Impact to availability of systems downstream or outside the vulnerable component’s security boundary.',
    options: [
      { value: 'H', label: 'High (H)', description: 'Total availability loss on subsequent systems (e.g., cascading outage, host crash).' },
      { value: 'L', label: 'Low (L)', description: 'Limited degradation or temporary interruption of subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No availability impact on subsequent systems.' },
    ],
  },

  // Threat
  {
    key: 'E',
    name: 'Exploit Maturity',
    group: 'Threat',
    description: 'Likelihood of the vulnerability being attacked based on active exploitation and public exploit availability.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Assumes worst-case threat (Attacked) per CVSS v4.0 specification.' },
      { value: 'A', label: 'Attacked (A)', description: 'Reported active exploitation in the wild or reliable automated attack tooling exists.' },
      { value: 'P', label: 'Proof-of-Concept (P)', description: 'Public PoC exploit code exists, or exploitation requires skilled manual adaptation; no widespread active attacks.' },
      { value: 'U', label: 'Unreported (U)', description: 'No known public PoC and no reported active exploitation.' },
    ],
  },

  // Security Requirements
  {
    key: 'CR',
    name: 'Confidentiality Requirement',
    group: 'Security Requirements',
    description: 'Organizational importance of data confidentiality for the affected asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Defaults to High in CVSS v4.0 scoring.' },
      { value: 'H', label: 'High (H)', description: 'Loss of confidentiality could have catastrophic organizational impact.' },
      { value: 'M', label: 'Medium (M)', description: 'Loss of confidentiality could have serious organizational impact.' },
      { value: 'L', label: 'Low (L)', description: 'Loss of confidentiality has limited organizational impact.' },
    ],
  },
  {
    key: 'IR',
    name: 'Integrity Requirement',
    group: 'Security Requirements',
    description: 'Organizational importance of data and system integrity for the affected asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Defaults to High in CVSS v4.0 scoring.' },
      { value: 'H', label: 'High (H)', description: 'Loss of integrity could have catastrophic organizational impact.' },
      { value: 'M', label: 'Medium (M)', description: 'Loss of integrity could have serious organizational impact.' },
      { value: 'L', label: 'Low (L)', description: 'Loss of integrity has limited organizational impact.' },
    ],
  },
  {
    key: 'AR',
    name: 'Availability Requirement',
    group: 'Security Requirements',
    description: 'Organizational importance of service uptime and availability for the affected asset.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Defaults to High in CVSS v4.0 scoring.' },
      { value: 'H', label: 'High (H)', description: 'Loss of availability could have catastrophic organizational impact.' },
      { value: 'M', label: 'Medium (M)', description: 'Loss of availability could have serious organizational impact.' },
      { value: 'L', label: 'Low (L)', description: 'Loss of availability has limited organizational impact.' },
    ],
  },

  // Modified Base
  {
    key: 'MAV',
    name: 'Modified Attack Vector',
    group: 'Modified Base',
    description: 'Overrides Attack Vector to reflect compensating network controls in your environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base Attack Vector value.' },
      { value: 'N', label: 'Network (N)', description: 'Remotely reachable in target environment.' },
      { value: 'A', label: 'Adjacent (A)', description: 'Restricted to adjacent network segment in target environment.' },
      { value: 'L', label: 'Local (L)', description: 'Restricted to local access in target environment.' },
      { value: 'P', label: 'Physical (P)', description: 'Restricted to physical access in target environment.' },
    ],
  },
  {
    key: 'MAC',
    name: 'Modified Attack Complexity',
    group: 'Modified Base',
    description: 'Overrides Attack Complexity based on local hardening or mitigations.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base Attack Complexity value.' },
      { value: 'L', label: 'Low (L)', description: 'No effective hardening lowers exploitability.' },
      { value: 'H', label: 'High (H)', description: 'Hardening increases exploit complexity in target environment.' },
    ],
  },
  {
    key: 'MAT',
    name: 'Modified Attack Requirements',
    group: 'Modified Base',
    description: 'Overrides Attack Requirements for your specific deployment configuration.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base Attack Requirements value.' },
      { value: 'N', label: 'None (N)', description: 'No prerequisite conditions required in target environment.' },
      { value: 'P', label: 'Present (P)', description: 'Specific prerequisite conditions must be met in target environment.' },
    ],
  },
  {
    key: 'MPR',
    name: 'Modified Privileges Required',
    group: 'Modified Base',
    description: 'Overrides Privileges Required when local authentication wrappers or gateways apply.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base Privileges Required value.' },
      { value: 'N', label: 'None (N)', description: 'No privileges required in target environment.' },
      { value: 'L', label: 'Low (L)', description: 'Low privileges required in target environment.' },
      { value: 'H', label: 'High (H)', description: 'High privileges required in target environment.' },
    ],
  },
  {
    key: 'MUI',
    name: 'Modified User Interaction',
    group: 'Modified Base',
    description: 'Overrides User Interaction for the target environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base User Interaction value.' },
      { value: 'N', label: 'None (N)', description: 'No user interaction needed.' },
      { value: 'P', label: 'Passive (P)', description: 'Passive user interaction needed.' },
      { value: 'A', label: 'Active (A)', description: 'Active user interaction needed.' },
    ],
  },
  {
    key: 'MVC',
    name: 'Modified Vulnerable System Confidentiality',
    group: 'Modified Base',
    description: 'Overrides Vulnerable System Confidentiality in the target environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base VC value.' },
      { value: 'H', label: 'High (H)', description: 'Total confidentiality loss on vulnerable component.' },
      { value: 'L', label: 'Low (L)', description: 'Limited confidentiality loss on vulnerable component.' },
      { value: 'N', label: 'None (N)', description: 'No confidentiality loss on vulnerable component.' },
    ],
  },
  {
    key: 'MVI',
    name: 'Modified Vulnerable System Integrity',
    group: 'Modified Base',
    description: 'Overrides Vulnerable System Integrity in the target environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base VI value.' },
      { value: 'H', label: 'High (H)', description: 'Total integrity loss on vulnerable component.' },
      { value: 'L', label: 'Low (L)', description: 'Limited integrity loss on vulnerable component.' },
      { value: 'N', label: 'None (N)', description: 'No integrity loss on vulnerable component.' },
    ],
  },
  {
    key: 'MVA',
    name: 'Modified Vulnerable System Availability',
    group: 'Modified Base',
    description: 'Overrides Vulnerable System Availability in the target environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base VA value.' },
      { value: 'H', label: 'High (H)', description: 'Total availability loss on vulnerable component.' },
      { value: 'L', label: 'Low (L)', description: 'Limited availability loss on vulnerable component.' },
      { value: 'N', label: 'None (N)', description: 'No availability loss on vulnerable component.' },
    ],
  },
  {
    key: 'MSC',
    name: 'Modified Subsequent System Confidentiality',
    group: 'Modified Base',
    description: 'Overrides Subsequent System Confidentiality in the target environment.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base SC value.' },
      { value: 'H', label: 'High (H)', description: 'Total confidentiality loss on subsequent systems.' },
      { value: 'L', label: 'Low (L)', description: 'Limited confidentiality loss on subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No confidentiality loss on subsequent systems.' },
    ],
  },
  {
    key: 'MSI',
    name: 'Modified Subsequent System Integrity',
    group: 'Modified Base',
    description: 'Overrides Subsequent System Integrity; supports Safety (S) when physical/human safety is affected.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base SI value.' },
      { value: 'S', label: 'Safety (S)', description: 'Compromise of subsequent system creates safety-critical failure (IEC 61508).' },
      { value: 'H', label: 'High (H)', description: 'Total integrity loss on subsequent systems.' },
      { value: 'L', label: 'Low (L)', description: 'Limited integrity loss on subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No integrity loss on subsequent systems.' },
    ],
  },
  {
    key: 'MSA',
    name: 'Modified Subsequent System Availability',
    group: 'Modified Base',
    description: 'Overrides Subsequent System Availability; supports Safety (S) when physical/human safety is affected.',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Use Base SA value.' },
      { value: 'S', label: 'Safety (S)', description: 'Outage of subsequent system creates safety-critical failure (IEC 61508).' },
      { value: 'H', label: 'High (H)', description: 'Total availability loss on subsequent systems.' },
      { value: 'L', label: 'Low (L)', description: 'Limited availability loss on subsequent systems.' },
      { value: 'N', label: 'None (N)', description: 'No availability loss on subsequent systems.' },
    ],
  },

  // Supplemental (Non-scoring)
  {
    key: 'S',
    name: 'Safety',
    group: 'Supplemental',
    description: 'Contextual indicator of potential physical harm or safety hazards (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Safety impact not evaluated.' },
      { value: 'N', label: 'Negligible (N)', description: 'No significant human safety consequences.' },
      { value: 'P', label: 'Present (P)', description: 'Exploitation may pose safety risks to people or physical environments.' },
    ],
  },
  {
    key: 'AU',
    name: 'Automatable',
    group: 'Supplemental',
    description: 'Indicates whether an attacker can automate all four phases of exploitation at scale (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Automatable status not evaluated.' },
      { value: 'N', label: 'No (N)', description: 'Cannot be reliably automated across targets.' },
      { value: 'Y', label: 'Yes (Y)', description: 'Reconnaissance, weaponization, delivery, and exploitation can be automated.' },
    ],
  },
  {
    key: 'R',
    name: 'Recovery',
    group: 'Supplemental',
    description: 'Resilience of the system to recover from exploitation (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Recovery mode not evaluated.' },
      { value: 'A', label: 'Automatic (A)', description: 'System recovers automatically without manual intervention.' },
      { value: 'U', label: 'User (U)', description: 'Requires manual intervention or restart to recover.' },
      { value: 'I', label: 'Irrecoverable (I)', description: 'System cannot recover without rebuild or hardware replacement.' },
    ],
  },
  {
    key: 'V',
    name: 'Value Density',
    group: 'Supplemental',
    description: 'Concentration of assets or data reachable from a single vulnerable instance (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Value density not evaluated.' },
      { value: 'D', label: 'Diffuse (D)', description: 'Limited resources per vulnerable system.' },
      { value: 'C', label: 'Concentrated (C)', description: 'High-value multi-tenant or central asset concentration.' },
    ],
  },
  {
    key: 'RE',
    name: 'Vulnerability Response Effort',
    group: 'Supplemental',
    description: 'Effort required by defenders to deploy mitigation or remediation (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'Response effort not evaluated.' },
      { value: 'L', label: 'Low (L)', description: 'Simple patch or configuration update.' },
      { value: 'M', label: 'Moderate (M)', description: 'Requires coordination, testing, or planned downtime.' },
      { value: 'H', label: 'High (H)', description: 'Significant operational disruption, hardware swap, or complex migration.' },
    ],
  },
  {
    key: 'U',
    name: 'Provider Urgency',
    group: 'Supplemental',
    description: 'Vendor/provider urgency guidance based on SSVC-style prioritization (does not affect score).',
    options: [
      { value: 'X', label: 'Not Defined (X)', description: 'No vendor urgency rating provided.' },
      { value: 'Clear', label: 'Clear', description: 'Informational or no immediate action required.' },
      { value: 'Green', label: 'Green', description: 'Standard scheduled patching cycle.' },
      { value: 'Amber', label: 'Amber', description: 'Prioritize mitigation faster than normal cadence.' },
      { value: 'Red', label: 'Red', description: 'Immediate emergency response recommended by provider.' },
    ],
  },
];
