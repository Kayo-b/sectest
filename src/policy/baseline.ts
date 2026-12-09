import type { BaselineEntryConfig } from '../config/schema.js';
import type { BaselineWarning, Finding, RawFinding } from '../engine/types.js';
import { computeFingerprint } from './fingerprint.js';

function normalizePath(p: string): string {
  if (p === '/') return '/';
  return p.replace(/\/+$/, '');
}

function isExpired(expiresIsoDate: string, now: Date): boolean {
  const endOfDayUtc = new Date(`${expiresIsoDate}T23:59:59.999Z`);
  return now.getTime() > endOfDayUtc.getTime();
}

function matchesBaseline(finding: RawFinding, entry: BaselineEntryConfig): boolean {
  if (finding.ruleId !== entry.ruleId) {
    return false;
  }
  if (entry.persona && finding.persona !== entry.persona) {
    return false;
  }
  if (entry.operationId && finding.operation.operationId === entry.operationId) {
    return true;
  }
  if (entry.method && entry.path) {
    return (
      finding.operation.method === entry.method &&
      normalizePath(finding.operation.path) === normalizePath(entry.path)
    );
  }
  return false;
}

export interface BaselineEvaluationResult {
  findings: Finding[];
  warnings: BaselineWarning[];
}

export function applyBaselines(
  rawFindings: RawFinding[],
  baselineEntries: BaselineEntryConfig[],
  now: Date = new Date(),
): BaselineEvaluationResult {
  const activeEntries: BaselineEntryConfig[] = [];
  const warnings: BaselineWarning[] = [];

  for (const entry of baselineEntries) {
    if (isExpired(entry.expires, now)) {
      const target = entry.operationId ?? `${entry.method} ${entry.path}`;
      warnings.push({
        ruleId: entry.ruleId,
        target,
        expires: entry.expires,
        message: `Baseline entry for ${entry.ruleId} on ${target} expired on ${entry.expires} and is no longer suppressing findings`,
      });
    } else {
      activeEntries.push(entry);
    }
  }

  const findings: Finding[] = rawFindings.map((raw) => {
    const fingerprint = computeFingerprint(
      raw.ruleId,
      raw.operation.method,
      raw.operation.path,
      raw.subjectKey,
    );
    const matched = activeEntries.find((entry) => matchesBaseline(raw, entry));
    if (matched) {
      return {
        ...raw,
        fingerprint,
        status: 'suppressed',
        suppression: {
          reason: matched.reason,
          expires: matched.expires,
        },
      };
    }
    return {
      ...raw,
      fingerprint,
      status: 'active',
    };
  });

  return { findings, warnings };
}
