import type { AuthzConfig, AuthzRuleConfig } from '../../config/schema.js';
import { SectestError } from '../../engine/types.js';
import type { SurfaceOperation, TargetSurface } from '../../surface/types.js';

function normalizePath(p: string): string {
  if (p === '/') return '/';
  return p.replace(/\/+$/, '');
}

export function resolveAuthzRuleOperation(
  rule: AuthzRuleConfig,
  surface: TargetSurface,
): SurfaceOperation | undefined {
  if (rule.operationId) {
    return surface.operations.find((op) => op.operationId === rule.operationId);
  }
  if (rule.method && rule.path) {
    const targetPath = normalizePath(rule.path);
    return surface.operations.find(
      (op) => op.method === rule.method && normalizePath(op.pathTemplate) === targetPath,
    );
  }
  return undefined;
}

export function validateAuthzRulesAgainstSurface(
  authz: AuthzConfig | undefined,
  surface: TargetSurface,
): void {
  if (!authz || authz.rules.length === 0) {
    return;
  }

  for (let i = 0; i < authz.rules.length; i += 1) {
    const rule = authz.rules[i]!;
    const op = resolveAuthzRuleOperation(rule, surface);
    if (!op) {
      const ref = rule.operationId ?? `${rule.method} ${rule.path}`;
      throw new SectestError(
        `authz.rules[${i}] references unknown OpenAPI operation "${ref}" (not found in "${surface.openApiPath}")`,
        'AUTHZ_UNKNOWN_OPERATION',
        2,
      );
    }
  }
}
