import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import { materializePath } from '../../surface/sentinels.js';
import { resolveAuthzRuleOperation } from './match.js';

function makeSubjectKey(persona: string, targetTenant?: string): string {
  return targetTenant ? `persona=${persona}|target=${targetTenant}` : `persona=${persona}`;
}

function serializeBody(body: unknown): { body?: string; defaultContentType?: string } {
  if (body === undefined) {
    return {};
  }
  if (typeof body === 'string') {
    return { body };
  }
  return {
    body: JSON.stringify(body),
    defaultContentType: 'application/json',
  };
}

export const authzMatrixCheck: ActiveCheck = {
  id: 'authz.matrix',
  layer: 'authz',
  prodSafe: false,
  description:
    'Evaluates Role x Tenant authorization rules for cross-tenant BOLA/IDOR, privilege escalation BFLA, denied-response data leaks, and allow-persona sanity.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const authz = ctx.authz;
    if (!authz || authz.rules.length === 0) {
      return [];
    }

    const resolver = ctx.credentialResolver;
    if (!resolver) {
      return [];
    }

    const findings: RawFinding[] = [];

    for (const rule of authz.rules) {
      const op = resolveAuthzRuleOperation(rule, ctx.surface);
      if (!op) {
        continue;
      }

      const tenantFixture = rule.targetTenant
        ? authz.tenants[rule.targetTenant]
        : undefined;
      const mergedPathParams: Record<string, string> = {
        ...(ctx.pathParams ?? {}),
        ...(tenantFixture?.params ?? {}),
        ...rule.pathParams,
      };
      const resolvedPath = materializePath(op.pathTemplate, op.parameters, mergedPathParams);
      const { body, defaultContentType } = serializeBody(rule.body);

      const baseHeaders: Record<string, string> = {
        ...(defaultContentType ? { 'Content-Type': defaultContentType } : {}),
        ...rule.headers,
      };

      // Execute deny assertions BEFORE allow assertions so destructive allow rules
      // (e.g. DELETE) cannot remove test fixtures prior to testing denied personas.
      for (const deny of rule.deny) {
        const creds = await resolver.resolve(deny.persona);
        const exchange = await ctx.probeClient.send({
          method: op.method,
          path: resolvedPath,
          headers: { ...baseHeaders, ...(creds.headers ?? {}) },
          query: { ...rule.query, ...(creds.query ?? {}) },
          body,
          operation: op,
        });

        const status = exchange.response.status;
        const subjectKey = makeSubjectKey(deny.persona, rule.targetTenant);
        const expectedStatuses =
          deny.expectStatus ??
          (deny.classification === 'privilege-escalation' ? [403] : [403, 404]);

        if (
          deny.classification === 'cross-tenant' &&
          (status < 200 || status >= 300) &&
          tenantFixture &&
          tenantFixture.forbiddenLeakMarkers.length > 0 &&
          exchange.rawBody
        ) {
          const leakedMarkerIdx = tenantFixture.forbiddenLeakMarkers.findIndex((marker) =>
            exchange.rawBody.includes(marker),
          );
          if (leakedMarkerIdx !== -1) {
            findings.push({
              ruleId: 'authz.cross-tenant-data-leak',
              layer: 'authz',
              severity: 'high',
              operation: {
                method: op.method,
                path: op.pathTemplate,
                operationId: op.operationId,
              },
              subjectKey,
              persona: deny.persona,
              targetTenant: rule.targetTenant,
              message: `Denied cross-tenant probe by "${deny.persona}" against tenant "${rule.targetTenant}" leaked a forbidden tenant marker (status ${status}) on ${op.method} ${op.pathTemplate}`,
              remediation:
                'Return generic authorization errors without echoing target tenant identifiers, emails, or resource payloads.',
              evidence: {
                request: exchange.request,
                response: exchange.response,
                details: {
                  persona: deny.persona,
                  targetTenant: rule.targetTenant ?? '',
                  markerIndex: leakedMarkerIdx,
                  observedStatus: status,
                },
              },
              tags: ['test-only', 'authz', 'bola', 'owasp-api1', 'cwe-200'],
            });
          }
        }

        if (status >= 200 && status < 300) {
          const isBfla = deny.classification === 'privilege-escalation';
          findings.push({
            ruleId: isBfla ? 'authz.privilege-escalation' : 'authz.cross-tenant-access',
            layer: 'authz',
            severity: 'critical',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey,
            persona: deny.persona,
            targetTenant: rule.targetTenant,
            message: isBfla
              ? `Privilege escalation (BFLA): persona "${deny.persona}" succeeded (${status}) on ${op.method} ${op.pathTemplate}`
              : `Cross-tenant access (BOLA/IDOR): persona "${deny.persona}" accessed tenant "${rule.targetTenant ?? 'target'}" resource (${status}) on ${op.method} ${op.pathTemplate}`,
            remediation: isBfla
              ? 'Enforce function-level role/permission checks fail-closed on the server and return 403 for unauthorized roles.'
              : 'Enforce object-level tenant ownership checks against the authenticated caller claims and return 403 or 404 for cross-tenant requests.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                persona: deny.persona,
                classification: deny.classification,
                ...(rule.targetTenant ? { targetTenant: rule.targetTenant } : {}),
                observedStatus: status,
                expectedStatuses: expectedStatuses.join(','),
              },
            },
            tags: isBfla
              ? ['test-only', 'authz', 'bfla', 'owasp-api5', 'cwe-285']
              : ['test-only', 'authz', 'bola', 'idor', 'owasp-api1', 'cwe-639'],
          });
          continue;
        }

        if (status >= 500) {
          findings.push({
            ruleId: 'authz.error-on-denied-access',
            layer: 'authz',
            severity: 'high',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey,
            persona: deny.persona,
            targetTenant: rule.targetTenant,
            message: `Denied probe by "${deny.persona}" triggered server error (${status}) on ${op.method} ${op.pathTemplate}`,
            remediation:
              'Handle authorization failures explicitly with 403 or 404 rather than unhandled server exceptions.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                persona: deny.persona,
                classification: deny.classification,
                observedStatus: status,
                expectedStatuses: expectedStatuses.join(','),
              },
            },
            tags: ['test-only', 'authz'],
          });
          continue;
        }

        if (!expectedStatuses.includes(status)) {
          findings.push({
            ruleId: 'authz.unexpected-deny-status',
            layer: 'authz',
            severity: 'medium',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey,
            persona: deny.persona,
            targetTenant: rule.targetTenant,
            message: `Denied probe by "${deny.persona}" returned status ${status} (expected ${expectedStatuses.join(' or ')}) on ${op.method} ${op.pathTemplate}`,
            remediation:
              'Verify the persona token is valid (not returning 401) and that authorization middleware returns the expected denial status.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                persona: deny.persona,
                classification: deny.classification,
                observedStatus: status,
                expectedStatuses: expectedStatuses.join(','),
              },
            },
            tags: ['test-only', 'authz'],
          });
        }
      }

      if (rule.verifyAllow) {
        for (const allowPersona of rule.allow) {
          const creds = await resolver.resolve(allowPersona);
          const exchange = await ctx.probeClient.send({
            method: op.method,
            path: resolvedPath,
            headers: { ...baseHeaders, ...(creds.headers ?? {}) },
            query: { ...rule.query, ...(creds.query ?? {}) },
            body,
            operation: op,
          });

          const status = exchange.response.status;
          if (status === 401 || status === 403) {
            findings.push({
              ruleId: 'authz.allowed-persona-denied',
              layer: 'authz',
              severity: 'medium',
              operation: {
                method: op.method,
                path: op.pathTemplate,
                operationId: op.operationId,
              },
              subjectKey: makeSubjectKey(allowPersona, rule.targetTenant),
              persona: allowPersona,
              targetTenant: rule.targetTenant,
              message: `Allowed persona "${allowPersona}" was rejected with ${status} on ${op.method} ${op.pathTemplate} — test token or fixture may be expired/misconfigured`,
              remediation:
                'Verify the allow-persona credentials are valid and authorized for the target tenant fixture so deny assertions cannot produce false passes.',
              evidence: {
                request: exchange.request,
                response: exchange.response,
                details: {
                  persona: allowPersona,
                  ...(rule.targetTenant ? { targetTenant: rule.targetTenant } : {}),
                  observedStatus: status,
                },
              },
              tags: ['test-only', 'authz', 'sanity'],
            });
          }
        }
      }
    }

    return findings;
  },
};
