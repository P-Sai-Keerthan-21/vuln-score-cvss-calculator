import React from 'react';
import { ExternalLink } from 'lucide-react';

interface GuideTopic {
  title: string;
  body: string;
  example: string;
}

const GUIDE_TOPICS: GuideTopic[] = [
  {
    title: 'What is CVSS?',
    body: 'The Common Vulnerability Scoring System (CVSS) is an open, vendor-neutral industry standard maintained by FIRST (Forum of Incident Response and Security Teams) for communicating the technical characteristics and severity of software vulnerabilities on a 0.0 to 10.0 scale.',
    example: 'A remotely exploitable authentication bypass with no privileges required and full system compromise receives a score near 9.3–10.0 (Critical).',
  },
  {
    title: 'Why is CVSS used?',
    body: 'Security teams, software vendors, and vulnerability databases (such as NVD) use CVSS to speak a shared, repeatable language when triaging findings, comparing technical severity across disparate products, and documenting laboratory or audit reports.',
    example: 'Instead of calling a bug "very bad", an assessor reports CVSS v4.0 8.7 (High) with a transparent vector string.',
  },
  {
    title: 'What is a Vulnerability vs. a CVE?',
    body: 'A vulnerability is a weakness in design, implementation, or configuration that an attacker can exploit. A CVE (Common Vulnerabilities and Exposures) identifier is a standardized catalog ID (such as CVE-2021-44228) assigned to a specific publicly disclosed vulnerability.',
    example: 'A custom web app SQL injection found during a lab test is a vulnerability even before any CVE ID is assigned.',
  },
  {
    title: 'What is a CVSS Vector String?',
    body: 'A vector string is a compact, human- and machine-readable text representation of every selected metric value used to compute the score. Pasting a vector string into any compliant CVSS calculator yields the exact same score.',
    example: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N → 9.3 (Critical).',
  },
  {
    title: 'Base Metrics (Intrinsic Severity)',
    body: 'Base metrics capture technical qualities that stay constant over time and across environments: how an attacker reaches the flaw (Exploitability) and what CIA damage occurs if exploited (Impact). Base metrics are always mandatory.',
    example: 'AV:N (Network) + PR:N (No privileges) + VC:H/VI:H/VA:H (Total system compromise).',
  },
  {
    title: 'Threat Metrics (CVSS v4.0) vs. Temporal Metrics (v3.1)',
    body: 'Threat metrics adjust severity based on real-world exploitation maturity over time. In CVSS v4.0, this is streamlined to Exploit Maturity (E: Attacked, Proof-of-Concept, Unreported). When set to Not Defined (X), v4.0 assumes worst-case (Attacked) so Base scores represent full technical risk.',
    example: 'Changing E:X to E:U (Unreported) lowers a 9.3 Base score to reflect the absence of known public exploits.',
  },
  {
    title: 'Environmental Metrics',
    body: 'Environmental metrics allow your organization to customize a score for a specific deployment using Security Requirements (CR, IR, AR) and Modified Base metrics (MAV, MPR, etc.) when compensating controls reduce exposure.',
    example: 'If an internet-facing bug is placed behind an internal VPN, setting MAV:A or MAV:L lowers the effective environmental score (CVSS-BE).',
  },
  {
    title: 'Supplemental Metrics (CVSS v4.0)',
    body: 'Supplemental metrics (Safety, Automatable, Recovery, Value Density, Vulnerability Response Effort, Provider Urgency) attach operational context to a vulnerability without altering the numeric CVSS score.',
    example: 'Marking AU:Y (Automatable) and S:P (Safety Present) flags wormable OT/IoT risks for faster response.',
  },
  {
    title: 'CVSS v3.1 vs. CVSS v4.0 Key Differences',
    body: 'CVSS v4.0 replaces v3.1’s single Scope (S:U/C) metric with explicit Vulnerable System (VC/VI/VA) and Subsequent System (SC/SI/SA) impacts, adds Attack Requirements (AT), distinguishes Passive vs. Active User Interaction, replaces equation-based Base math with 270 MacroVectors + interpolation, and introduces Supplemental metrics.',
    example: 'In v4.0, Stored XSS cleanly shows Low Vulnerable impact (VC:L/VI:L) alongside Subsequent browser impact (SC:L/SI:L) without distorting scope multipliers.',
  },
  {
    title: 'Vulnerability Severity vs. Organizational Risk',
    body: 'CVSS measures technical severity, NOT overall business risk. Two systems with the same CVSS 9.3 flaw carry vastly different organizational risk depending on whether the host is an isolated test VM or an internet-facing payment gateway.',
    example: 'Use CVSS for technical severity, then combine it with Asset Criticality, Internet Exposure, and Existing Controls when prioritizing patches.',
  },
];

const OFFICIAL_LINKS = [
  {
    label: 'FIRST CVSS v4.0 Specification Document',
    url: 'https://www.first.org/cvss/v4.0/specification-document',
  },
  {
    label: 'FIRST CVSS v4.0 User Guide',
    url: 'https://www.first.org/cvss/v4.0/user-guide',
  },
  {
    label: 'Official FIRST CVSS v4.0 Calculator',
    url: 'https://www.first.org/cvss/calculator/4.0',
  },
  {
    label: 'FIRST CVSS v3.1 Specification Document',
    url: 'https://www.first.org/cvss/v3.1/specification-document',
  },
];

export const GuidePage: React.FC = () => {
  return (
    <div>
      <div className="page-header">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '6px' }}>
            <span className="pill pill-muted">Experiment 1 Reference</span>
          </div>
          <h1 className="page-title">CVSS Learning Guide</h1>
          <p className="page-subtitle">
            Structured concepts, practical examples, and official FIRST reference documentation for VAPT students and analysts.
          </p>
        </div>
      </div>

      {/* Severity Scale Quick Reference */}
      <div className="card" style={{ marginBottom: '18px' }}>
        <h2 className="card-title" style={{ marginBottom: '10px' }}>
          Qualitative Severity Rating Scale (CVSS v3.1 &amp; v4.0)
        </h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' }}>
          {[
            { label: 'None', range: '0.0', cls: 'sev-none' },
            { label: 'Low', range: '0.1 – 3.9', cls: 'sev-low' },
            { label: 'Medium', range: '4.0 – 6.9', cls: 'sev-medium' },
            { label: 'High', range: '7.0 – 8.9', cls: 'sev-high' },
            { label: 'Critical', range: '9.0 – 10.0', cls: 'sev-critical' },
          ].map((band) => (
            <div
              key={band.label}
              style={{
                padding: '12px 14px',
                borderRadius: '12px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-color)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <span className={`sev-badge ${band.cls}`}>{band.label}</span>
              <span className="mono" style={{ fontSize: '12.5px', fontWeight: 600 }}>
                {band.range}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Topic Cards Grid */}
      <div className="dashboard-top-grid">
        {GUIDE_TOPICS.map((topic) => (
          <article key={topic.title} className="card col-6">
            <h2 style={{ margin: '0 0 8px', fontSize: '15.5px', fontWeight: 600 }}>
              {topic.title}
            </h2>
            <p style={{ margin: '0 0 12px', fontSize: '13.5px', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
              {topic.body}
            </p>
            <div
              style={{
                padding: '10px 12px',
                borderRadius: '10px',
                backgroundColor: 'var(--bg-inset)',
                border: '1px solid var(--border-color)',
                fontSize: '12.5px',
              }}
            >
              <strong>Example:</strong>{' '}
              <span className="mono" style={{ fontSize: '12px' }}>
                {topic.example}
              </span>
            </div>
          </article>
        ))}
      </div>

      {/* Official Links */}
      <div className="card" style={{ marginTop: '4px' }}>
        <h2 className="card-title" style={{ marginBottom: '12px' }}>
          Official FIRST Documentation &amp; Calculators
        </h2>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
          {OFFICIAL_LINKS.map((link) => (
            <a
              key={link.url}
              href={link.url}
              target="_blank"
              rel="noreferrer"
              className="btn"
              style={{ textDecoration: 'none' }}
            >
              {link.label}
              <ExternalLink size={13} />
            </a>
          ))}
        </div>
      </div>
    </div>
  );
};
