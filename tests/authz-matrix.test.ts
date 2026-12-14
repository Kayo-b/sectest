import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CredentialResolver } from '../src/auth/resolver.js';
import { createDefaultRegistry, executeEngineRun } from '../src/index.js';
import type { AuthzConfig } from '../src/config/schema.js';
import type { TargetSurface } from '../src/surface/types.js';
import { REDACTED } from '../src/http/redactor.js';

describe('Layer 2 authz matrix checks and coverage', () => {
  let server: http.Server;
  let baseUrl: string;
  let callOrder: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const auth = req.headers.authorization ?? '';
      callOrder.push(`${req.method} ${url.pathname} ${auth}`);

      // /accounts/tenant-a/users -> BOLA bug: accepts tenantB_admin; rejects tenantB_member with 403 leaking email
      if (url.pathname === '/accounts/tenant-a/users' && req.method === 'GET') {
        if (auth === 'Bearer tok-a-admin' || auth === 'Bearer tok-b-admin') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ users: ['alice@tenant-a.example'] }));
          return;
        }
        if (auth === 'Bearer tok-b-member') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              error: 'forbidden: alice@tenant-a.example belongs to another tenant',
            }),
          );
          return;
        }
        res.writeHead(401);
        res.end();
        return;
      }

      // DELETE /accounts/tenant-a/users/u1 -> BFLA bug: accepts tenantA_member!
      if (url.pathname === '/accounts/tenant-a/users/u1' && req.method === 'DELETE') {
        if (auth === 'Bearer tok-a-admin' || auth === 'Bearer tok-a-member') {
          res.writeHead(204);
          res.end();
          return;
        }
        if (auth === 'Bearer tok-b-admin') {
          res.writeHead(403);
          res.end('{"error":"forbidden"}');
          return;
        }
        res.writeHead(401);
        res.end();
        return;
      }

      // /accounts/tenant-a/expired-check -> allow persona receives 401 (expired token)
      if (url.pathname === '/accounts/tenant-a/expired-check' && req.method === 'GET') {
        res.writeHead(401);
        res.end('{"error":"token expired"}');
        return;
      }

      // /accounts/tenant-a/crash -> 500 on denied access
      if (url.pathname === '/accounts/tenant-a/crash' && req.method === 'GET') {
        if (auth === 'Bearer tok-a-admin') {
          res.writeHead(200);
          res.end('{}');
          return;
        }
        res.writeHead(500);
        res.end('crash');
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
      targetName: 'authz-unit-api',
      baseUrl,
      openApiPath: 'inline.yaml',
      openApiVersion: '3.0.3',
      securitySchemes: { bearerAuth: bearer },
      operations: [
        {
          method: 'GET',
          pathTemplate: '/health',
          resolvedPath: '/health',
          operationId: 'getHealth',
          effectiveSecurity: [],
          effectiveAuth: { source: 'spec', schemes: [] },
          isDeclaredPublic: true,
          publicReason: 'Public health',
          parameters: [],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/accounts/{accountId}/users',
          resolvedPath: '/accounts/sectest-probe/users',
          operationId: 'listAccountUsers',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [{ name: 'accountId', in: 'path', required: true }],
          tags: [],
        },
        {
          method: 'DELETE',
          pathTemplate: '/accounts/{accountId}/users/{userId}',
          resolvedPath: '/accounts/sectest-probe/users/sectest-probe',
          operationId: 'deleteAccountUser',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [
            { name: 'accountId', in: 'path', required: true },
            { name: 'userId', in: 'path', required: true },
          ],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/accounts/{accountId}/expired-check',
          resolvedPath: '/accounts/sectest-probe/expired-check',
          operationId: 'expiredCheck',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [{ name: 'accountId', in: 'path', required: true }],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/accounts/{accountId}/crash',
          resolvedPath: '/accounts/sectest-probe/crash',
          operationId: 'crashCheck',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [{ name: 'accountId', in: 'path', required: true }],
          tags: [],
        },
        {
          method: 'GET',
          pathTemplate: '/billing/invoices',
          resolvedPath: '/billing/invoices',
          operationId: 'listInvoices',
          effectiveSecurity: [[bearer]],
          effectiveAuth: { source: 'spec', schemes: [bearer] },
          isDeclaredPublic: false,
          parameters: [],
          tags: [],
        },
      ],
    };
  }

  function makeResolver(env: Record<string, string>) {
    return new CredentialResolver({
      personas: {
        tenantA_admin: {
          type: 'bearer-env',
          env: 'TOK_A_ADMIN',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
        tenantA_member: {
          type: 'bearer-env',
          env: 'TOK_A_MEMBER',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
        tenantB_admin: {
          type: 'bearer-env',
          env: 'TOK_B_ADMIN',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
        tenantB_member: {
          type: 'bearer-env',
          env: 'TOK_B_MEMBER',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env,
    });
  }

  const envTokens = {
    TOK_A_ADMIN: 'tok-a-admin',
    TOK_A_MEMBER: 'tok-a-member',
    TOK_B_ADMIN: 'tok-b-admin',
    TOK_B_MEMBER: 'tok-b-member',
  };

  const authzConfig: AuthzConfig = {
    tenants: {
      tenantA: {
        params: { accountId: 'tenant-a', userId: 'u1' },
        forbiddenLeakMarkers: ['alice@tenant-a.example'],
      },
    },
    reportUnmappedOperations: true,
    rules: [
      {
        operationId: 'listAccountUsers',
        targetTenant: 'tenantA',
        pathParams: {},
        query: {},
        headers: {},
        allow: ['tenantA_admin'],
        verifyAllow: true,
        deny: [
          { persona: 'tenantB_admin', classification: 'cross-tenant' },
          { persona: 'tenantB_member', classification: 'cross-tenant' },
        ],
      },
      {
        operationId: 'deleteAccountUser',
        targetTenant: 'tenantA',
        pathParams: {},
        query: {},
        headers: {},
        allow: ['tenantA_admin'],
        verifyAllow: true,
        deny: [
          { persona: 'tenantA_member', classification: 'privilege-escalation' },
          { persona: 'tenantB_admin', classification: 'cross-tenant' },
        ],
      },
      {
        operationId: 'expiredCheck',
        targetTenant: 'tenantA',
        pathParams: {},
        query: {},
        headers: {},
        allow: ['tenantA_admin'],
        verifyAllow: true,
        deny: [],
      },
      {
        operationId: 'crashCheck',
        targetTenant: 'tenantA',
        pathParams: {},
        query: {},
        headers: {},
        allow: ['tenantA_admin'],
        verifyAllow: false,
        deny: [{ persona: 'tenantB_admin', classification: 'cross-tenant' }],
      },
    ],
  };

  it('catches BOLA, BFLA, 403 marker leak, expired allow token, 500 deny error, unmapped routes, and runs deny before allow', async () => {
    callOrder = [];
    const result = await executeEngineRun({
      surface: makeSurface(),
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['authz'],
      authz: authzConfig,
      credentialResolver: makeResolver(envTokens),
    });

    const find = (ruleId: string, persona?: string) =>
      result.rawFindings.find(
        (f) => f.ruleId === ruleId && (persona === undefined || f.persona === persona),
      );

    // BOLA/IDOR
    const bola = find('authz.cross-tenant-access', 'tenantB_admin');
    expect(bola?.severity).toBe('critical');
    expect(bola?.targetTenant).toBe('tenantA');
    expect(bola?.evidence.request?.headers.Authorization).toBe(REDACTED);

    // 403 data leak marker
    const leak = find('authz.cross-tenant-data-leak', 'tenantB_member');
    expect(leak?.severity).toBe('high');

    // BFLA
    const bfla = find('authz.privilege-escalation', 'tenantA_member');
    expect(bfla?.severity).toBe('critical');

    // Expired allow token sanity check
    const expiredAllow = find('authz.allowed-persona-denied', 'tenantA_admin');
    expect(expiredAllow?.severity).toBe('medium');

    // 500 on denied access
    const crashDeny = find('authz.error-on-denied-access', 'tenantB_admin');
    expect(crashDeny?.severity).toBe('high');

    // verifyAllow: false respected on crashCheck (tenantA_admin never called /crash)
    expect(callOrder.some((c) => c.includes('/accounts/tenant-a/crash Bearer tok-a-admin'))).toBe(
      false,
    );

    // Deny calls on DELETE must precede allow call on DELETE
    const deleteCalls = callOrder.filter((c) => c.startsWith('DELETE '));
    expect(deleteCalls[0]).toContain('tok-a-member');
    expect(deleteCalls[1]).toContain('tok-b-admin');
    expect(deleteCalls[2]).toContain('tok-a-admin');

    // Unmapped protected operation flagged; public /health not flagged
    const unmapped = result.rawFindings.filter((f) => f.ruleId === 'authz.unmapped-operation');
    expect(unmapped).toHaveLength(1);
    expect(unmapped[0]?.operation.path).toBe('/billing/invoices');
    expect(unmapped[0]?.severity).toBe('low');
  });

  it('hard-blocks authz layer on prod and skips persona resolution when prod runs default layers', async () => {
    callOrder = [];
    // Explicit --layers authz on prod MUST fail fast with exit code 2 and 0 requests
    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'prod',
        registry: createDefaultRegistry(),
        requestedLayers: ['authz'],
        authz: authzConfig,
        credentialResolver: makeResolver({}), // empty env!
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });
    expect(callOrder).toEqual([]);

    // Default prod run skips non-prodSafe authz checks and NEVER resolves persona tokens
    const prodRes = await executeEngineRun({
      surface: makeSurface(),
      stage: 'prod',
      registry: createDefaultRegistry(),
      authz: authzConfig,
      credentialResolver: makeResolver({}), // unset env vars must NOT fail prod!
    });
    expect(prodRes.rawFindings.some((f) => f.layer === 'authz')).toBe(false);
  });

  it('fails fast with exit code 2 if --layers authz is requested with no rules or unknown OpenAPI operation', async () => {
    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'test',
        registry: createDefaultRegistry(),
        requestedLayers: ['authz'],
        authz: undefined,
        credentialResolver: makeResolver(envTokens),
      }),
    ).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });

    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'test',
        registry: createDefaultRegistry(),
        requestedLayers: ['authz'],
        authz: {
          tenants: {},
          reportUnmappedOperations: true,
          rules: [
            {
              operationId: 'nonExistentOp',
              pathParams: {},
              query: {},
              headers: {},
              allow: ['tenantA_admin'],
              verifyAllow: true,
              deny: [],
            },
          ],
        },
        credentialResolver: makeResolver(envTokens),
      }),
    ).rejects.toMatchObject({
      code: 'AUTHZ_UNKNOWN_OPERATION',
      exitCode: 2,
    });
  });
});
