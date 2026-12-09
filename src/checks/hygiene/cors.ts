import type { PassiveInspector, ProbeExchange, RawFinding } from '../../engine/types.js';
import type { SurfaceOperation } from '../../surface/types.js';

export const corsInspector: PassiveInspector = {
  id: 'hygiene.cors-wildcard-credentials',
  layer: 'hygiene',
  description: 'Detects unsafe CORS responses combining wildcard or reflected untrusted origins with Allow-Credentials: true.',

  inspect(exchange: ProbeExchange, operation: SurfaceOperation): RawFinding[] {
    const allowOrigin = exchange.rawHeaders['access-control-allow-origin']?.trim();
    const allowCredentials = exchange.rawHeaders['access-control-allow-credentials']
      ?.trim()
      .toLowerCase();

    if (!allowOrigin || allowCredentials !== 'true') {
      return [];
    }

    const sentOrigin =
      exchange.request.headers.Origin ?? exchange.request.headers.origin;
    const isWildcard = allowOrigin === '*';
    const isUntrustedReflection = Boolean(sentOrigin && allowOrigin === sentOrigin);

    if (!isWildcard && !isUntrustedReflection) {
      return [];
    }

    return [
      {
        ruleId: 'hygiene.cors-wildcard-credentials',
        layer: 'hygiene',
        severity: 'high',
        operation: {
          method: operation.method,
          path: operation.pathTemplate,
          operationId: operation.operationId,
        },
        message: isWildcard
          ? `Unsafe CORS policy on ${operation.method} ${operation.pathTemplate}: Access-Control-Allow-Origin "*" combined with Access-Control-Allow-Credentials: true`
          : `Unsafe CORS policy on ${operation.method} ${operation.pathTemplate}: reflected untrusted Origin with Access-Control-Allow-Credentials: true`,
        remediation:
          'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins when Access-Control-Allow-Credentials is true.',
        evidence: {
          request: exchange.request,
          response: exchange.response,
          details: {
            allowOrigin,
            allowCredentials,
          },
        },
        tags: ['prod-safe', 'hygiene', 'cors', 'cwe-942'],
      },
    ];
  },
};
