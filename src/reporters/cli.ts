import type { Reporter, RunReport } from '../engine/types.js';
import { SEVERITY_RANK } from '../policy/gate.js';

export const cliReporter: Reporter = {
  format: 'cli',

  render(report: RunReport): string {
    const { summary, findings, warnings } = report;
    const lines: string[] = [];

    lines.push(`sectest v${report.toolVersion} — ${summary.targetName}`);
    lines.push(
      `Target: ${summary.baseUrl} | Stage: ${summary.stage} | Fail-On: ${summary.failOn} | Duration: ${summary.durationMs}ms`,
    );
    lines.push(
      `Operations: ${summary.checkedOperations} checked, ${summary.skippedOperations} skipped (${summary.totalOperations} total)`,
    );
    lines.push(
      `Findings: ${summary.activeFindings} active (critical: ${summary.bySeverity.critical}, high: ${summary.bySeverity.high}, medium: ${summary.bySeverity.medium}, low: ${summary.bySeverity.low}, info: ${summary.bySeverity.info}), ${summary.suppressedFindings} suppressed`,
    );

    if (warnings.length > 0) {
      lines.push('');
      lines.push('Warnings:');
      for (const w of warnings) {
        lines.push(`  [WARN] ${w.message}`);
      }
    }

    const active = findings
      .filter((f) => f.status === 'active')
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

    if (active.length > 0) {
      lines.push('');
      lines.push('Active Findings:');
      for (const f of active) {
        const personaSuffix = f.persona ? ` [persona: ${f.persona}]` : '';
        const authSourceSuffix = f.authSource === 'contract' ? ' [authSource: contract]' : '';
        lines.push(
          `  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.operation.method} ${f.operation.path})${personaSuffix}${authSourceSuffix} [${f.fingerprint}]`,
        );
        lines.push(`    ${f.message}`);
        lines.push(`    Remediation: ${f.remediation}`);
      }
    }

    const suppressed = findings.filter((f) => f.status === 'suppressed');
    if (suppressed.length > 0) {
      lines.push('');
      lines.push('Suppressed Findings (Baseline):');
      for (const f of suppressed) {
        lines.push(
          `  [SUPPRESSED] ${f.ruleId} (${f.operation.method} ${f.operation.path}) — ${f.suppression?.reason ?? ''} (expires ${f.suppression?.expires ?? ''})`,
        );
      }
    }

    lines.push('');
    lines.push(`Result: ${summary.passed ? 'PASS' : 'FAIL'} (exit ${summary.exitCode})`);
    return lines.join('\n');
  },
};
