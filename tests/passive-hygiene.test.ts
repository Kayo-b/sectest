import { describe, expect, it } from 'vitest';
import {
  corsInspector,
  secretLeakInspector,
  stackTraceInspector,
} from '../src/checks/hygiene/index.js';
import type { ProbeExchange } from '../src/engine/types.js';
import type { SurfaceOperation } from '../src/surface/types.js';
import { REDACTED, redactHeaders, redactText } from '../src/http/redactor.js';

const op: SurfaceOperation = {
  method: 'GET',
  pathTemplate: '/v1/users',
  resolvedPath: '/v1/users',
  operationId: 'listUsers',
  effectiveSecurity: [],
  effectiveAuth: { source: 'spec', schemes: [] },
  isDeclaredPublic: false,
  parameters: [],
  tags: [],
};

function makeExchange(
  status: number,
  rawHeaders: Record<string, string>,
  rawBody: string,
): ProbeExchange {
  return {
    request: {
      method: 'GET',
      url: 'https://api.example.com/v1/users',
      headers: {},
    },
    response: {
      status,
      statusText: status === 500 ? 'Internal Server Error' : 'OK',
      headers: redactHeaders(rawHeaders),
      bodyExcerpt: rawBody ? redactText(rawBody, 300) : undefined,
    },
    rawHeaders,
    rawBody,
    durationMs: 12,
  };
}

describe('stackTraceInspector', () => {
  it('flags Node.js, Java, Python, and SQL stack traces', () => {
    const payloads = [
      'TypeError: boom\n    at Function.Module._load (/app/server.js:42:10)',
      'java.lang.NullPointerException: null\n\tat com.example.AuthFilter.doFilter(AuthFilter.java:88)',
      'Traceback (most recent call last):\n  File "/srv/app/views.py", line 17, in get',
      'ERROR: SQLSTATE[42P01]: Undefined table: users',
    ];

    for (const payload of payloads) {
      const findings = stackTraceInspector.inspect(makeExchange(500, {}, payload), op);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.ruleId).toBe('hygiene.stack-trace-leak');
      expect(findings[0]?.severity).toBe('medium');
    }
  });

  it('ignores clean structured JSON error payloads', () => {
    const findings = stackTraceInspector.inspect(
      makeExchange(401, {}, JSON.stringify({ error: 'unauthorized', requestId: 'req-123' })),
      op,
    );
    expect(findings).toEqual([]);
  });
});

describe('corsInspector', () => {
  it('flags wildcard Access-Control-Allow-Origin combined with Allow-Credentials: true', () => {
    const findings = corsInspector.inspect(
      makeExchange(
        200,
        {
          'access-control-allow-origin': '*',
          'access-control-allow-credentials': 'true',
        },
        '{}',
      ),
      op,
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('hygiene.cors-wildcard-credentials');
    expect(findings[0]?.severity).toBe('high');
  });

  it('allows explicit trusted origin with Allow-Credentials: true', () => {
    const findings = corsInspector.inspect(
      makeExchange(
        200,
        {
          'access-control-allow-origin': 'https://app.example.com',
          'access-control-allow-credentials': 'true',
        },
        '{}',
      ),
      op,
    );
    expect(findings).toEqual([]);
  });
});

describe('secretLeakInspector', () => {
  it('flags AWS keys and private key blocks while redacting the leaked value', () => {
    const awsKey = 'AKIAIOSFODNN7EXAMPLE';
    const findings = secretLeakInspector.inspect(
      makeExchange(500, {}, `debug config: aws_key=${awsKey}`),
      op,
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('hygiene.secret-in-response');
    expect(findings[0]?.severity).toBe('high');
    expect(findings[0]?.evidence.response?.bodyExcerpt).not.toContain(awsKey);
    expect(findings[0]?.evidence.response?.bodyExcerpt).toContain(REDACTED);

    const pemFindings = secretLeakInspector.inspect(
      makeExchange(200, {}, '-----BEGIN PRIVATE KEY-----\nMIIE...secret...\n-----END PRIVATE KEY-----'),
      op,
    );
    expect(pemFindings).toHaveLength(1);
    expect(pemFindings[0]?.evidence.response?.bodyExcerpt).not.toContain('MIIE');
  });

  it('returns empty for responses without secrets', () => {
    const findings = secretLeakInspector.inspect(
      makeExchange(401, { 'content-type': 'application/json' }, '{"error":"unauthorized"}'),
      op,
    );
    expect(findings).toEqual([]);
  });
});
