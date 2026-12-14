import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import { READ_ONLY_METHODS } from '../../surface/types.js';

export const undeclaredPublicRouteCheck: ActiveCheck = {
  id: 'auth.undeclared-public-route',
  layer: 'auth',
  prodSafe: true,
  description: 'Flags operations with no effective authentication scheme that are not explicitly listed in publicRoutes.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];

    for (const op of ctx.surface.operations) {
      if (op.effectiveAuth.schemes.length === 0 && !op.isDeclaredPublic) {
        findings.push({
          ruleId: 'auth.undeclared-public-route',
          layer: 'auth',
          severity: 'high',
          operation: {
            method: op.method,
            path: op.pathTemplate,
            operationId: op.operationId,
          },
          message: `Operation ${op.method} ${op.pathTemplate} has no effective authentication scheme and is not listed in publicRoutes`,
          remediation:
            'Attach an authentication security scheme in OpenAPI, declare it in sectest.yaml declaredAuth, or allowlist the route in publicRoutes with a documented reason.',
          evidence: {
            details: {
              effectiveAuthSchemeCount: 0,
              declaredPublic: false,
            },
          },
          tags: ['prod-safe', 'auth', 'openapi', 'owasp-api2'],
        });
      }
    }

    return findings;
  },
};

export const missingCredentialCheck: ActiveCheck = {
  id: 'auth.missing-credential',
  layer: 'auth',
  prodSafe: true,
  description: 'Calls every protected operation without credentials and verifies 401/403 enforcement.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];

    await Promise.all(
      ctx.operations.map(async (op) => {
        if (op.isDeclaredPublic) {
          // Benign read-only probe allows passive hygiene inspectors to observe declared public routes.
          if (READ_ONLY_METHODS.has(op.method)) {
            await ctx.probeClient.send({
              method: op.method,
              path: op.resolvedPath,
              operation: op,
            });
          }
          return;
        }

        const exchange = await ctx.probeClient.send({
          method: op.method,
          path: op.resolvedPath,
          operation: op,
        });

        const status = exchange.response.status;
        if (status === 401 || status === 403) {
          return;
        }

        if (status >= 200 && status < 300) {
          findings.push({
            ruleId: 'auth.missing-credential',
            layer: 'auth',
            severity: 'critical',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            authSource: op.effectiveAuth.source,
            message: `Protected operation ${op.method} ${op.pathTemplate} succeeded (${status}) without credentials`,
            remediation:
              'Verify API gateway authorizer wiring and application authentication middleware reject unauthenticated requests with 401 or 403.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                observedStatus: status,
                expectedStatuses: '401,403',
              },
            },
            tags: ['prod-safe', 'auth', 'owasp-api2', 'cwe-306'],
          });
          return;
        }

        if (status >= 500) {
          findings.push({
            ruleId: 'auth.error-on-unauthenticated',
            layer: 'auth',
            severity: 'high',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            authSource: op.effectiveAuth.source,
            message: `Protected operation ${op.method} ${op.pathTemplate} returned server error (${status}) on unauthenticated request`,
            remediation:
              'Handle missing authentication credentials cleanly in auth middleware and return 401 or 403 before invoking business logic.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                observedStatus: status,
                expectedStatuses: '401,403',
              },
            },
            tags: ['prod-safe', 'auth', 'owasp-api2'],
          });
          return;
        }

        findings.push({
          ruleId: 'auth.unexpected-unauthenticated-status',
          layer: 'auth',
          severity: 'medium',
          operation: {
            method: op.method,
            path: op.pathTemplate,
            operationId: op.operationId,
          },
          authSource: op.effectiveAuth.source,
          message: `Protected operation ${op.method} ${op.pathTemplate} returned unexpected status ${status} (expected 401 or 403) without credentials`,
          remediation:
            'Ensure authentication middleware runs before route resolution or redirects and returns 401 or 403 for unauthenticated API calls.',
          evidence: {
            request: exchange.request,
            response: exchange.response,
            details: {
              observedStatus: status,
              expectedStatuses: '401,403',
            },
          },
          tags: ['prod-safe', 'auth', 'owasp-api2'],
        });
      }),
    );

    return findings;
  },
};
