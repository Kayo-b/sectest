import type { Finding, Reporter, RunReport } from '../engine/types.js';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export const junitReporter: Reporter = {
  format: 'junit',

  render(report: RunReport): string {
    const { summary, operations, findings } = report;
    const activeByOp = new Map<string, Finding[]>();
    for (const f of findings) {
      if (f.status !== 'active') continue;
      const key = `${f.operation.method}|${f.operation.path}`;
      const list = activeByOp.get(key) ?? [];
      list.push(f);
      activeByOp.set(key, list);
    }

    const failedOps = operations.filter(
      (op) => (activeByOp.get(`${op.method}|${op.path}`)?.length ?? 0) > 0,
    ).length;

    const lines: string[] = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<testsuites name="sectest" tests="${operations.length}" failures="${failedOps}" skipped="${summary.skippedOperations}" time="${(summary.durationMs / 1000).toFixed(3)}">`,
      `  <testsuite name="${escapeXml(summary.targetName)}" tests="${operations.length}" failures="${failedOps}" skipped="${summary.skippedOperations}" time="${(summary.durationMs / 1000).toFixed(3)}">`,
    ];

    for (const op of operations) {
      const name = `${op.method} ${op.path}`;
      const classname = `sectest.${summary.targetName}`;
      const opFindings = activeByOp.get(`${op.method}|${op.path}`) ?? [];

      if (op.skipped && opFindings.length === 0) {
        lines.push(
          `    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}">`,
        );
        lines.push(
          `      <skipped message="${escapeXml(op.skipReason ?? 'Skipped')}" />`,
        );
        lines.push('    </testcase>');
        continue;
      }

      if (opFindings.length === 0) {
        lines.push(
          `    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}" />`,
        );
        continue;
      }

      lines.push(
        `    <testcase classname="${escapeXml(classname)}" name="${escapeXml(name)}">`,
      );
      for (const f of opFindings) {
        const authSourceLine = f.authSource ? `\nauthSource: ${f.authSource}` : '';
        const body = `${f.message}\nRemediation: ${f.remediation}${authSourceLine}\nFingerprint: ${f.fingerprint}`;
        lines.push(
          `      <failure message="${escapeXml(f.message)}" type="${escapeXml(f.ruleId)}">${escapeXml(body)}</failure>`,
        );
      }
      lines.push('    </testcase>');
    }

    lines.push('  </testsuite>');
    lines.push('</testsuites>');
    return lines.join('\n');
  },
};
