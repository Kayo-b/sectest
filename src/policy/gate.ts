import type { ExitCode, Finding, Severity } from '../engine/types.js';

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface PolicyGateEvaluation {
  activeFindings: number;
  suppressedFindings: number;
  bySeverity: Record<Severity, number>;
  passed: boolean;
  exitCode: ExitCode;
}

export function evaluatePolicyGate(
  findings: Finding[],
  failOn: Severity,
): PolicyGateEvaluation {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let activeFindings = 0;
  let suppressedFindings = 0;
  let failed = false;
  const threshold = SEVERITY_RANK[failOn];

  for (const finding of findings) {
    if (finding.status === 'suppressed') {
      suppressedFindings += 1;
      continue;
    }
    activeFindings += 1;
    bySeverity[finding.severity] += 1;
    if (SEVERITY_RANK[finding.severity] >= threshold) {
      failed = true;
    }
  }

  return {
    activeFindings,
    suppressedFindings,
    bySeverity,
    passed: !failed,
    exitCode: failed ? 1 : 0,
  };
}
