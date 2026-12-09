import type { PassiveInspector, ProbeExchange, RawFinding } from '../../engine/types.js';
import type { SurfaceOperation } from '../../surface/types.js';
import { redactText } from '../../http/redactor.js';

interface SignatureRule {
  label: string;
  pattern: RegExp;
}

const STACK_TRACE_SIGNATURES: readonly SignatureRule[] = [
  {
    label: 'Node.js/JavaScript stack frame',
    pattern: /\bat\s+(?:async\s+)?[A-Za-z0-9_$.<>[\]]+\s+\([^)]+\.(?:js|ts|mjs|cjs):\d+:\d+\)/,
  },
  {
    label: 'Java/JVM stack trace',
    pattern: /\b(?:java|javax|org\.springframework|kotlin)\.[A-Za-z0-9_.]+(?:Exception|Error)\b|\bat\s+[a-zA-Z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)/,
  },
  {
    label: 'Python traceback',
    pattern: /Traceback \(most recent call last\):[\s\S]*?File "[^"]+", line \d+/,
  },
  {
    label: 'Go runtime panic',
    pattern: /\bgoroutine \d+ \[running\]:|panic:\s+runtime error:/,
  },
  {
    label: 'SQL/database error leak',
    pattern: /\bSQLSTATE\[[0-9A-Z]+\]|\bPostgreSQL[^\n]*ERROR:|\b(?:PG::[A-Za-z]+Error|MySQLSyntaxErrorException|SQLite3::SQLException|ORA-\d{5})\b/i,
  },
];

export const stackTraceInspector: PassiveInspector = {
  id: 'hygiene.stack-trace-leak',
  layer: 'hygiene',
  description: 'Detects exposed server stack traces and unhandled database/framework errors in HTTP responses.',

  inspect(exchange: ProbeExchange, operation: SurfaceOperation): RawFinding[] {
    if (!exchange.rawBody) {
      return [];
    }

    for (const sig of STACK_TRACE_SIGNATURES) {
      const match = sig.pattern.exec(exchange.rawBody);
      if (match) {
        const start = Math.max(0, match.index - 40);
        const end = Math.min(exchange.rawBody.length, match.index + match[0].length + 100);
        const excerpt = redactText(exchange.rawBody.slice(start, end), 240);

        return [
          {
            ruleId: 'hygiene.stack-trace-leak',
            layer: 'hygiene',
            severity: 'medium',
            operation: {
              method: operation.method,
              path: operation.pathTemplate,
              operationId: operation.operationId,
            },
            message: `Response exposed internal error details (${sig.label}) on ${operation.method} ${operation.pathTemplate}`,
            remediation:
              'Return generic structured error responses in production and log stack traces only on the server side.',
            evidence: {
              request: exchange.request,
              response: {
                ...exchange.response,
                bodyExcerpt: excerpt,
              },
              details: {
                signature: sig.label,
                status: exchange.response.status,
              },
            },
            tags: ['prod-safe', 'hygiene', 'cwe-209'],
          },
        ];
      }
    }

    return [];
  },
};
