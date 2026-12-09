import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import { resolveAuthzRuleOperation } from './match.js';

export const unmappedOperationCheck: ActiveCheck = {
  id: 'authz.unmapped-operation',
  layer: 'authz',
  prodSafe: false,
  description: 'Reports protected OpenAPI operations that have no entry in authz.rules.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const authz = ctx.authz;
    if (!authz || !authz.reportUnmappedOperations || authz.rules.length === 0) {
      return [];
    }

    const mappedKeys = new Set<string>();
    for (const rule of authz.rules) {
      const op = resolveAuthzRuleOperation(rule, ctx.surface);
      if (op) {
        mappedKeys.add(`${op.method}|${op.pathTemplate}`);
      }
    }

    const findings: RawFinding[] = [];
    for (const op of ctx.surface.operations) {
      if (op.isDeclaredPublic) {
        continue;
      }
      const key = `${op.method}|${op.pathTemplate}`;
      if (!mappedKeys.has(key)) {
        findings.push({
          ruleId: 'authz.unmapped-operation',
          layer: 'authz',
          severity: 'low',
          operation: {
            method: op.method,
            path: op.pathTemplate,
            operationId: op.operationId,
          },
          message: `Protected operation ${op.method} ${op.pathTemplate} has no authorization matrix rule in authz.rules`,
          remediation:
            'Add an allow/deny rule for this operation in sectest.yaml authz.rules, or declare it in publicRoutes if intentionally public.',
          evidence: {
            details: {
              mappedInAuthzMatrix: false,
            },
          },
          tags: ['test-only', 'authz', 'coverage'],
        });
      }
    }

    return findings;
  },
};
