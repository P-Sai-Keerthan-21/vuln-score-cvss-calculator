import { VulnerabilityInfo } from '../types/cvss';

export interface ValidationErrors {
  name?: string;
  cveId?: string;
  discoveryDate?: string;
}

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;

export function validateVulnerabilityInfo(info: VulnerabilityInfo): ValidationErrors {
  const errors: ValidationErrors = {};

  if (!info.name.trim()) {
    errors.name = 'Vulnerability name is required to save or generate a formal assessment report.';
  } else if (info.name.trim().length < 3) {
    errors.name = 'Vulnerability name must be at least 3 characters.';
  }

  if (info.cveId.trim() && !CVE_PATTERN.test(info.cveId.trim())) {
    errors.cveId = 'CVE ID must follow the format CVE-YYYY-NNNN (e.g., CVE-2024-12345).';
  }

  if (info.discoveryDate.trim()) {
    const parsed = Date.parse(info.discoveryDate);
    if (Number.isNaN(parsed)) {
      errors.discoveryDate = 'Enter a valid discovery date.';
    }
  }

  return errors;
}

export function hasValidationErrors(errors: ValidationErrors): boolean {
  return Object.keys(errors).length > 0;
}
