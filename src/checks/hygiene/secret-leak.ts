import type { PassiveInspector, ProbeExchange, RawFinding } from '../../engine/types.js';
import type { SurfaceOperation } from '../../surface/types.js';
import { redactText } from '../../http/redactor.js';

interface SecretPattern {
  kind: string;
  pattern: RegExp;
}

const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    kind: 'private-key-block',
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
  {
    kind: 'aws-access-key',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    kind: 'github-token',
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/,
  },
  {
    kind: 'jwt-token',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/,
  },
];

export const secretLeakInspector: PassiveInspector = {
  id: 'hygiene.secret-in-response',
  layer: 'hygiene',
  description: 'Detects high-confidence secret or token leakage in HTTP response headers and bodies.',

  inspect(exchange: ProbeExchange, operation: SurfaceOperation): RawFinding[] {
    const headerBlob = Object.entries(exchange.rawHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');

    const sources: Array<{ where: 'body' | 'headers'; text: string }> = [
      { where: 'body', text: exchange.rawBody },
      { where: 'headers', text: headerBlob },
    ];

    for (const source of sources) {
      if (!source.text) continue;
      for (const sig of SECRET_PATTERNS) {
        if (sig.pattern.test(source.text)) {
          return [
            {
              ruleId: 'hygiene.secret-in-response',
              layer: 'hygiene',
              severity: 'high',
              operation: {
                method: operation.method,
                path: operation.pathTemplate,
                operationId: operation.operationId,
              },
              message: `Response ${source.where} leaked a potential secret (${sig.kind}) on ${operation.method} ${operation.pathTemplate}`,
              remediation:
                'Remove secrets, private keys, and unexpected bearer tokens from API responses and error payloads.',
              evidence: {
                request: exchange.request,
                response: {
                  ...exchange.response,
                  bodyExcerpt: exchange.rawBody
                    ? redactText(exchange.rawBody, 240)
                    : undefined,
                },
                details: {
                  secretKind: sig.kind,
                  location: source.where,
                  status: exchange.response.status,
                },
              },
              tags: ['prod-safe', 'hygiene', 'secrets', 'cwe-200'],
            },
          ];
        }
      }
    }

    return [];
  },
};
