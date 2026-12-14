import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import type { ResolvedSecurityScheme } from '../../surface/types.js';

const DUMMY_INVALID_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzZWN0ZXN0LWludmFsaWQifQ.invalidsignature000000';
const DUMMY_INVALID_BASIC = 'c2VjdGVzdDppbnZhbGlk'; // sectest:invalid
const DUMMY_INVALID_API_KEY = 'sectest-invalid-key-00000000';

interface InvalidProbe {
  label: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
}

function buildInvalidProbe(scheme: ResolvedSecurityScheme): InvalidProbe | undefined {
  switch (scheme.kind) {
    case 'http-bearer':
    case 'oauth2':
    case 'openIdConnect':
      return {
        label: 'invalid-bearer-jwt',
        headers: { Authorization: `Bearer ${DUMMY_INVALID_JWT}` },
      };
    case 'http-basic':
      return {
        label: 'invalid-basic-auth',
        headers: { Authorization: `Basic ${DUMMY_INVALID_BASIC}` },
      };
    case 'apiKey': {
      const paramName = scheme.paramName ?? 'X-Api-Key';
      if (scheme.in === 'query') {
        return {
          label: 'invalid-query-apikey',
          query: { [paramName]: DUMMY_INVALID_API_KEY },
        };
      }
      if (scheme.in === 'cookie') {
        return {
          label: 'invalid-cookie-apikey',
          headers: { Cookie: `${paramName}=${DUMMY_INVALID_API_KEY}` },
        };
      }
      return {
        label: 'invalid-header-apikey',
        headers: { [paramName]: DUMMY_INVALID_API_KEY },
      };
    }
    default:
      return undefined;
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

export const invalidCredentialCheck: ActiveCheck = {
  id: 'auth.invalid-credential-accepted',
  layer: 'auth',
  prodSafe: true,
  description: 'Verifies protected endpoints reject syntactically plausible but invalid dummy credentials.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const findings: RawFinding[] = [];

    await Promise.all(
      ctx.operations.map(async (op) => {
        if (op.isDeclaredPublic) {
          return;
        }

        const schemes = uniqueSchemes(op.effectiveAuth.schemes);
        for (const scheme of schemes) {
          const probe = buildInvalidProbe(scheme);
          if (!probe) continue;

          const exchange = await ctx.probeClient.send({
            method: op.method,
            path: op.resolvedPath,
            headers: probe.headers,
            query: probe.query,
            operation: op,
          });

          const status = exchange.response.status;
          if (status >= 200 && status < 300) {
            findings.push({
              ruleId: 'auth.invalid-credential-accepted',
              layer: 'auth',
              severity: 'critical',
              operation: {
                method: op.method,
                path: op.pathTemplate,
                operationId: op.operationId,
              },
              authSource: op.effectiveAuth.source,
              message: `Protected operation ${op.method} ${op.pathTemplate} accepted an invalid credential (${probe.label} for scheme "${scheme.name}") and returned ${status}`,
              remediation:
                'Verify token signature, issuer, expiration, and API key lookup fail closed with 401 or 403.',
              evidence: {
                request: exchange.request,
                response: exchange.response,
                details: {
                  scheme: scheme.name,
                  probe: probe.label,
                  observedStatus: status,
                },
              },
              tags: ['prod-safe', 'auth', 'owasp-api2', 'cwe-287'],
            });
          }
        }
      }),
    );

    return findings;
  },
};
