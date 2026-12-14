import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CredentialResolver } from '../src/auth/resolver.js';
import { createDefaultRegistry, executeEngineRun } from '../src/index.js';
import type { TargetSurface } from '../src/surface/types.js';
import { REDACTED } from '../src/http/redactor.js';

describe('Layer 3 input boundary check and runner integration', () => {
  let server: http.Server;
  let baseUrl: string;
  let seenUrls: string[] = [];

  beforeAll(async () => {
    server = http.createServer(async (req, res) => {
      const rawUrl = req.url ?? '/';
      seenUrls.push(`${req.method} ${rawUrl}`);
      const url = new URL(rawUrl, 'http://127.0.0.1');
      const auth = req.headers.authorization;

      const chunks: Buffer[] = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      }
      const rawBody = Buffer.concat(chunks).toString('utf8');

      // /v1/search?q=... -> NUL byte triggers 500; oversized triggers 400
      if (url.pathname === '/v1/search') {
        if (auth !== 'Bearer valid-member-tok') {
          res.writeHead(401);
          res.end('{"error":"unauthorized"}');
          return;
        }
        if (rawUrl.includes('%00')) {
          res.writeHead(500);
          res.end('Unhandled NUL byte error');
          return;
        }
        const q = url.searchParams.get('q') ?? '';
        if (q.length > 50) {
          res.writeHead(400);
          res.end('{"error":"q too long"}');
          return;
        }
        res.writeHead(200);
        res.end('{"hits":[]}');
        return;
      }

      // POST /v1/notes -> comment accepts unbounded length (201), title rejects >50 (422), priority wrong type crashes (500), nul-byte in title rejected (400)
      if (url.pathname === '/v1/notes' && req.method === 'POST') {
        if (auth !== 'Bearer valid-member-tok') {
          res.writeHead(401);
          res.end('{"error":"unauthorized"}');
          return;
        }
        const body = JSON.parse(rawBody || '{}') as Record<string, unknown>;
        if (typeof body.priority !== 'number') {
          res.writeHead(500);
          res.end('TypeError: priority must be int');
          return;
        }
        if (typeof body.title !== 'string' || body.title.includes('\u0000') || body.title.length > 50) {
          res.writeHead(422);
          res.end('{"error":"invalid title"}');
          return;
        }
        if (typeof body.comment === 'string' && body.comment.includes('\u0000')) {
          res.writeHead(201);
          res.end('{"id":"note-nul"}');
          return;
        }
        // No length limit check on comment!
        res.writeHead(201);
        res.end('{"id":"note-ok"}');
        return;
      }

      // /v1/admin-only -> always 403 for member persona
      if (url.pathname === '/v1/admin-only') {
        res.writeHead(403);
        res.end('{"error":"forbidden"}');
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  function makeSurface(): TargetSurface {
    const bearer = {
      name: 'bearerAuth',
      kind: 'http-bearer' as const,
      in: 'header' as const,
      paramName: 'Authorization',
      scheme: 'bearer',
    };
    return {
      targetName: 'input-unit-api',
      baseUrl,
      openApiPath: 'inline.yaml',
      openApiVersion: '3.0.3',
      securitySchemes: { bearerAuth: bearer },
      operations: [
        {
          method: 'GET',
          pathTemplate: '/v1/search',
          resolvedPath: '/v1/search',
          operationId: 'searchItems',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [
            { name: 'q', in: 'query', required: false, schema: { type: 'string', maxLength: 50 } },
          ],
          tags: [],
        },
        {
          method: 'POST',
          pathTemplate: '/v1/notes',
          resolvedPath: '/v1/notes',
          operationId: 'createNote',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          requestBody: {
            contentType: 'application/json',
            required: true,
            properties: [
              { name: 'comment', required: false, schema: { type: 'string' } },
              { name: 'priority', required: true, schema: { type: 'integer' } },
              { name: 'title', required: true, schema: { type: 'string', maxLength: 50 } },
            ],
          },
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/v1/admin-only',
          resolvedPath: '/v1/admin-only',
          operationId: 'adminSearch',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [{ name: 'q', in: 'query', required: false, schema: { type: 'string' } }],
          tags: [],
        },
      ],
    };
  }

  function makeResolver() {
    return new CredentialResolver({
      personas: {
        member: {
          type: 'bearer-env',
          env: 'MEMBER_TOK',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: { MEMBER_TOK: 'valid-member-tok' },
    });
  }

  it('flags NUL-byte 500/2xx, unbounded length 2xx, type-confusion 500, and auth-blocked probes while respecting excludeOperations', async () => {
    seenUrls = [];
    const result = await executeEngineRun({
      surface: makeSurface(),
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['input'],
      input: {
        persona: 'member',
        defaultMaxLength: 1024,
        maxProbesPerOperation: 12,
        probes: ['nul-byte', 'length-limit', 'type-confusion'],
        excludeOperations: [],
      },
      credentialResolver: makeResolver(),
    });

    const find = (ruleId: string, path: string) =>
      result.rawFindings.find((f) => f.ruleId === ruleId && f.operation.path === path);

    // Query NUL byte -> 500
    const qNul = find('input.nul-byte-server-error', '/v1/search');
    expect(qNul?.severity).toBe('high');
    expect(qNul?.evidence.request?.headers.Authorization).toBe(REDACTED);

    // Query length limit -> properly rejected 400 (no finding!)
    expect(find('input.length-limit-missing', '/v1/search')).toBeUndefined();

    // Body comment NUL byte -> accepted 201
    expect(find('input.nul-byte-accepted', '/v1/notes')?.severity).toBe('medium');

    // Body comment unbounded length -> accepted 201
    const lenMissing = find('input.length-limit-missing', '/v1/notes');
    expect(lenMissing?.severity).toBe('medium');
    expect(lenMissing?.evidence.details?.probeLength).toBe(1025);

    // Body priority wrong type -> 500
    expect(find('input.type-confusion-server-error', '/v1/notes')?.severity).toBe('high');

    // Admin-only route blocked by 403 -> low input.probe-blocked-by-auth emitted ONCE
    const blocked = result.rawFindings.filter((f) => f.ruleId === 'input.probe-blocked-by-auth');
    expect(blocked).toHaveLength(1);
    expect(blocked[0]?.severity).toBe('low');

    // Verify excludeOperations skips excluded op completely
    seenUrls = [];
    await executeEngineRun({
      surface: makeSurface(),
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['input'],
      input: {
        persona: 'member',
        defaultMaxLength: 1024,
        maxProbesPerOperation: 12,
        probes: ['nul-byte'],
        excludeOperations: ['searchItems', 'POST /v1/notes', 'adminSearch'],
      },
      credentialResolver: makeResolver(),
    });
    expect(seenUrls).toEqual([]);
  });

  it('refuses --layers input on prod with exit code 2 and stays quiet in test stage when not opted in', async () => {
    seenUrls = [];
    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'prod',
        registry: createDefaultRegistry(),
        requestedLayers: ['input'],
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });
    expect(seenUrls).toEqual([]);

    // In test stage with no input config and no explicit --layers input, Layer 3 does not fire
    const defaultTest = await executeEngineRun({
      surface: makeSurface(),
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['auth'],
    });
    expect(defaultTest.rawFindings.some((f) => f.layer === 'input')).toBe(false);
  });
});
