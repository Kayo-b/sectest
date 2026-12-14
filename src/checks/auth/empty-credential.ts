import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import type { ResolvedSecurityScheme } from '../../surface/types.js';

interface EmptyProbeVariant {
  label: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
}

function buildEmptyVariants(scheme: ResolvedSecurityScheme): EmptyProbeVariant[] {
  switch (scheme.kind) {
    case 'http-bearer':
    case 'oauth2':
    case 'openIdConnect':
      return [
        { label: 'empty-bearer', headers: { Authorization: 'Bearer ' } },
        { label: 'whitespace-bearer', headers: { Authorization: 'Bearer    ' } },
        { label: 'empty-authorization', headers: { Authorization: '' } },
      ];
    case 'http-basic':
      return [
        { label: 'empty-basic', headers: { Authorization: 'Basic ' } },
        { label: 'empty-authorization', headers: { Authorization: '' } },
      ];
    case 'apiKey': {
      const paramName = scheme.paramName ?? 'X-Api-Key';
      if (scheme.in === 'query') {
        return [
          { label: 'empty-query-apikey', query: { [paramName]: '' } },
          { label: 'whitespace-query-apikey', query: { [paramName]: '   ' } },
        ];
      }
      if (scheme.in === 'cookie') {
        return [
          { label: 'empty-cookie-apikey', headers: { Cookie: `${paramName}=` } },
        ];
      }
      return [
        { label: 'empty-header-apikey', headers: { [paramName]: '' } },
        { label: 'whitespace-header-apikey', headers: { [paramName]: '   ' } },
      ];
    }
    default:
      return [];
  }
}

function uniqueSchemes(schemes: ResolvedSecurityScheme[]): ResolvedSecurityScheme[] {
  const seen = new Map<string, ResolvedSecurityScheme>();
  for (const s of schemes) {
    const key = `${s.kind}:${s.in ?? ''}:${s.paramName ?? s.name}`;
    if (!seen.has(key)) {
      seen.set(key, s);
    }
  }
  return Array.from(seen.values());
}

export const emptyCredentialCheck: ActiveCheck = {
  id: 'auth.empty-credential-accepted',
  layer: 'auth',
  prodSafe: true,
  description: 'Verifies protected endpoints reject empty and whitespace-only credentials matching declared OpenAPI security schemes.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];

    await Promise.all(
      ctx.operations.map(async (op) => {
        if (op.isDeclaredPublic) {
          return;
        }

        const schemes = uniqueSchemes(op.effectiveAuth.schemes);
        for (const scheme of schemes) {
          const variants = buildEmptyVariants(scheme);
          for (const variant of variants) {
            const exchange = await ctx.probeClient.send({
              method: op.method,
              path: op.resolvedPath,
              headers: variant.headers,
              query: variant.query,
              operation: op,
            });

            const status = exchange.response.status;
            if (status >= 200 && status < 300) {
              findings.push({
                ruleId: 'auth.empty-credential-accepted',
                layer: 'auth',
                severity: 'critical',
                operation: {
                  method: op.method,
                  path: op.pathTemplate,
                  operationId: op.operationId,
                },
                authSource: op.effectiveAuth.source,
                message: `Protected operation ${op.method} ${op.pathTemplate} accepted an empty/blank credential (${variant.label} for scheme "${scheme.name}") and returned ${status}`,
                remediation:
                  'Reject empty or whitespace-only API keys and authorization tokens explicitly before validation, returning 401 or 403.',
                evidence: {
                  request: exchange.request,
                  response: exchange.response,
                  details: {
                    scheme: scheme.name,
                    variant: variant.label,
                    observedStatus: status,
                  },
                },
                tags: ['prod-safe', 'auth', 'owasp-api2', 'cwe-287'],
              });
              break;
            }
          }
        }
      }),
    );

    return findings;
  },
};
