import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { BUILT_IN_AUTH_CHECKS } from '../src/checks/auth/index.js';
import { BUILT_IN_PASSIVE_INSPECTORS } from '../src/checks/hygiene/index.js';
import { PluginRegistry } from '../src/engine/registry.js';
import { executeEngineRun } from '../src/engine/runner.js';
import type { ActiveCheck } from '../src/engine/types.js';
import type { TargetSurface } from '../src/surface/types.js';
import { REDACTED } from '../src/http/redactor.js';

describe('Layer 1 auth boundary checks and engine runner', () => {
  let server: http.Server;
  let baseUrl: string;
  let requestLog: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      requestLog.push(`${req.method} ${req.url}`);
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const auth = req.headers.authorization;
      const apiKey = req.headers['x-api-key'];

      if (url.pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"status":"ok"}');
        return;
      }

      if (url.pathname === '/gateway-broken') {
        // Silently disabled authorizer returns 200 to everything
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"accounts":[{"id":1}]}');
        return;
      }

      if (url.pathname === '/empty-key-bug') {
        // Rejects missing header with 401, but accepts empty X-Api-Key!
        if (apiKey === undefined) {
          res.writeHead(401);
          res.end('{"error":"missing key"}');
          return;
        }
        if (apiKey === '' || String(apiKey).trim() === '') {
          res.writeHead(200);
          res.end('{"internal":"leaked"}');
          return;
        }
        res.writeHead(403);
        res.end('{"error":"bad key"}');
        return;
      }

      if (url.pathname === '/fail-open-jwt') {
        // Rejects missing or empty auth, but fails open on any non-empty Bearer token
        if (!auth || auth.trim() === '' || auth.trim() === 'Bearer') {
          res.writeHead(401);
          res.end('{"error":"unauthorized"}');
          return;
        }
        res.writeHead(200);
        res.end('{"admin":true}');
        return;
      }

      if (url.pathname === '/auth-crash') {
        res.writeHead(500);
        res.end('Internal crash');
        return;
      }

      if (url.pathname === '/auth-redirect') {
        res.writeHead(302, { Location: '/login' });
        res.end();
        return;
      }

      if (url.pathname === '/hardened') {
        res.writeHead(401);
        res.end('{"error":"unauthorized"}');
        return;
      }

      if (url.pathname === '/items/0' && req.method === 'DELETE') {
        res.writeHead(200);
        res.end('{"deleted":true}');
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

  function makeRegistry(): PluginRegistry {
    const reg = new PluginRegistry();
    for (const c of BUILT_IN_AUTH_CHECKS) reg.registerCheck(c);
    for (const p of BUILT_IN_PASSIVE_INSPECTORS) reg.registerPassiveInspector(p);
    return reg;
  }

  function makeSurface(): TargetSurface {
    const bearer = {
      name: 'bearerAuth',
      kind: 'http-bearer' as const,
      in: 'header' as const,
      paramName: 'Authorization',
      scheme: 'bearer',
    };
    const apiKey = {
      name: 'apiKeyAuth',
      kind: 'apiKey' as const,
      in: 'header' as const,
      paramName: 'X-Api-Key',
    };

    return {
      targetName: 'unit-api',
      baseUrl,
      openApiPath: 'inline.yaml',
      openApiVersion: '3.0.3',
      securitySchemes: { bearerAuth: bearer, apiKeyAuth: apiKey },
      operations: [
        {
          method: 'GET',
          pathTemplate: '/health',
          resolvedPath: '/health',
          operationId: 'getHealth',
          effectiveSecurity: [],
          effectiveAuth: { source: 'spec', schemes: [] },
          isDeclaredPublic: true,
          publicReason: 'Liveness probe',
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/gateway-broken',
          resolvedPath: '/gateway-broken',
          operationId: 'listAccounts',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/empty-key-bug',
          resolvedPath: '/empty-key-bug',
          operationId: 'internalHealth',
          effectiveSecurity: [[apiKey]],
          effectiveAuth: { source: 'spec', schemes: [apiKey] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/fail-open-jwt',
          resolvedPath: '/fail-open-jwt',
          operationId: 'adminPanel',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/auth-crash',
          resolvedPath: '/auth-crash',
          operationId: 'authCrash',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/auth-redirect',
          resolvedPath: '/auth-redirect',
          operationId: 'authRedirect',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/hardened',
          resolvedPath: '/hardened',
          operationId: 'hardenedRoute',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/undeclared-public',
          resolvedPath: '/hardened',
          operationId: 'undeclaredRoute',
          effectiveSecurity: [],
          effectiveAuth: { source: 'spec', schemes: [] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
        {
          method: 'DELETE',
          pathTemplate: '/items/{id}',
          resolvedPath: '/items/0',
          operationId: 'deleteItem',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
      ],
    };
  }

  it('catches all Layer 1 auth failure modes and skips mutating operations in prod', async () => {
    requestLog = [];
    const result = await executeEngineRun({
      surface: makeSurface(),
      stage: 'prod',
      registry: makeRegistry(),
    });

    // Mutating DELETE must never be called in prod
    expect(requestLog.some((r) => r.startsWith('DELETE'))).toBe(false);
    const deleteOp = result.operations.find((o) => o.method === 'DELETE');
    expect(deleteOp?.skipped).toBe(true);

    const byKey = (ruleId: string, path: string) =>
      result.rawFindings.find((f) => f.ruleId === ruleId && f.operation.path === path);

    // Public health endpoint should have zero auth findings
    expect(result.rawFindings.filter((f) => f.operation.path === '/health')).toEqual([]);

    // Hardened route should have zero findings
    expect(result.rawFindings.filter((f) => f.operation.path === '/hardened')).toEqual([]);

    // Silently disabled gateway auth
    expect(byKey('auth.missing-credential', '/gateway-broken')?.severity).toBe('critical');

    // Empty X-Api-Key accepted
    const emptyKeyFinding = byKey('auth.empty-credential-accepted', '/empty-key-bug');
    expect(emptyKeyFinding?.severity).toBe('critical');
    expect(emptyKeyFinding?.evidence.request?.headers['X-Api-Key']).toBe(REDACTED);

    // Fail-open JWT accepted
    const invalidJwtFinding = byKey('auth.invalid-credential-accepted', '/fail-open-jwt');
    expect(invalidJwtFinding?.severity).toBe('critical');
    expect(invalidJwtFinding?.evidence.request?.headers.Authorization).toBe(REDACTED);

    // 500 on unauthenticated
    expect(byKey('auth.error-on-unauthenticated', '/auth-crash')?.severity).toBe('high');

    // 302 redirect on unauthenticated (without following)
    expect(byKey('auth.unexpected-unauthenticated-status', '/auth-redirect')?.severity).toBe(
      'medium',
    );

    // Undeclared public route flagged
    expect(byKey('auth.undeclared-public-route', '/undeclared-public')?.severity).toBe('high');
  });

  it('probes mutating operations in test stage', async () => {
    requestLog = [];
    const result = await executeEngineRun({
      surface: makeSurface(),
      stage: 'test',
      registry: makeRegistry(),
    });

    expect(requestLog.some((r) => r.startsWith('DELETE /items/0'))).toBe(true);
    expect(
      result.rawFindings.some(
        (f) => f.ruleId === 'auth.missing-credential' && f.operation.method === 'DELETE',
      ),
    ).toBe(true);
  });

  it('refuses explicitly requested test-only check layer on prod before sending any HTTP request', async () => {
    requestLog = [];
    const registry = makeRegistry();
    const testOnlyCheck: ActiveCheck = {
      id: 'authz.cross-tenant',
      layer: 'authz',
      prodSafe: false,
      description: 'Test-only cross-tenant check',
      async run() {
        return [];
      },
    };
    registry.registerCheck(testOnlyCheck);

    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'prod',
        registry,
        requestedLayers: ['authz'],
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });

    expect(requestLog).toEqual([]);
  });

  it('probes contract-declared api-key, bearer, and basic operations via effectiveAuth and tags findings with authSource contract', async () => {
    const observedHeaders: Array<{ path: string; headerName: string; value: string | undefined }> = [];
    const customServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (url.pathname === '/declared-apikey') {
        const key = req.headers['x-gateway-key'];
        observedHeaders.push({
          path: url.pathname,
          headerName: 'x-gateway-key',
          value: typeof key === 'string' ? key : undefined,
        });
        // Reject missing, accept empty key, reject invalid
        if (key === undefined) {
          res.writeHead(401);
          res.end();
          return;
        }
        if (String(key).trim() === '') {
          res.writeHead(200);
          res.end('{"leaked":"empty-key"}');
          return;
        }
        res.writeHead(403);
        res.end();
        return;
      }
      if (url.pathname === '/declared-bearer') {
        const auth = req.headers.authorization;
        observedHeaders.push({
          path: url.pathname,
          headerName: 'authorization',
          value: typeof auth === 'string' ? auth : undefined,
        });
        res.writeHead(200);
        res.end('{"leaked":"open"}');
        return;
      }
      if (url.pathname === '/declared-basic') {
        const auth = req.headers.authorization;
        observedHeaders.push({
          path: url.pathname,
          headerName: 'authorization',
          value: typeof auth === 'string' ? auth : undefined,
        });
        if (!auth || auth.trim() === '' || auth.trim() === 'Basic') {
          res.writeHead(401);
          res.end();
          return;
        }
        res.writeHead(200);
        res.end('{"leaked":"invalid-basic"}');
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => customServer.listen(0, '127.0.0.1', () => resolve()));
    const { port } = customServer.address() as AddressInfo;
    const customBaseUrl = `http://127.0.0.1:${port}`;

    try {
      const surface: TargetSurface = {
        targetName: 'declared-auth-unit',
        baseUrl: customBaseUrl,
        openApiPath: 'inline.yaml',
        openApiVersion: '3.0.3',
        securitySchemes: {},
        operations: [
          {
            method: 'GET',
            pathTemplate: '/declared-apikey',
            resolvedPath: '/declared-apikey',
            operationId: 'getDeclaredApiKey',
            effectiveSecurity: [],
            effectiveAuth: {
              source: 'contract',
              schemes: [
                {
                  name: 'declared:api-key:x-gateway-key',
                  kind: 'apiKey',
                  in: 'header',
                  paramName: 'x-gateway-key',
                },
              ],
            },
            isDeclaredPublic: false,
            parameters: [],
            tags: [],
          },
          {
            method: 'GET',
            pathTemplate: '/declared-bearer',
            resolvedPath: '/declared-bearer',
            operationId: 'getDeclaredBearer',
            effectiveSecurity: [],
            effectiveAuth: {
              source: 'contract',
              schemes: [
                {
                  name: 'declared:bearer',
                  kind: 'http-bearer',
                  scheme: 'bearer',
                  in: 'header',
                  paramName: 'Authorization',
                },
              ],
            },
            isDeclaredPublic: false,
            parameters: [],
            tags: [],
          },
          {
            method: 'GET',
            pathTemplate: '/declared-basic',
            resolvedPath: '/declared-basic',
            operationId: 'getDeclaredBasic',
            effectiveSecurity: [],
            effectiveAuth: {
              source: 'contract',
              schemes: [
                {
                  name: 'declared:basic',
                  kind: 'http-basic',
                  scheme: 'basic',
                  in: 'header',
                  paramName: 'Authorization',
                },
              ],
            },
            isDeclaredPublic: false,
            parameters: [],
            tags: [],
          },
        ],
      };

      const result = await executeEngineRun({
        surface,
        stage: 'test',
        registry: makeRegistry(),
      });

      // No undeclared-public-route finding for any contract-declared operation
      expect(
        result.rawFindings.filter((f) => f.ruleId === 'auth.undeclared-public-route'),
      ).toEqual([]);

      // API-key empty credential finding carries authSource: contract
      const apiKeyFinding = result.rawFindings.find(
        (f) => f.ruleId === 'auth.empty-credential-accepted' && f.operation.path === '/declared-apikey',
      );
      expect(apiKeyFinding?.authSource).toBe('contract');
      expect(observedHeaders.some((h) => h.path === '/declared-apikey' && h.value === '')).toBe(true);

      // Bearer unauthenticated finding carries authSource: contract
      const bearerFinding = result.rawFindings.find(
        (f) => f.ruleId === 'auth.missing-credential' && f.operation.path === '/declared-bearer',
      );
      expect(bearerFinding?.authSource).toBe('contract');
      expect(
        observedHeaders.some(
          (h) => h.path === '/declared-bearer' && h.value?.startsWith('Bearer '),
        ),
      ).toBe(true);

      // Basic invalid credential finding carries authSource: contract
      const basicFinding = result.rawFindings.find(
        (f) =>
          f.ruleId === 'auth.invalid-credential-accepted' && f.operation.path === '/declared-basic',
      );
      expect(basicFinding?.authSource).toBe('contract');
      expect(
        observedHeaders.some(
          (h) => h.path === '/declared-basic' && h.value?.startsWith('Basic '),
        ),
      ).toBe(true);
    } finally {
      await new Promise<void>((resolve) => customServer.close(() => resolve()));
    }
  });
});
