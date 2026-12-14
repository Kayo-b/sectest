import http from 'node:http';
import type { AddressInfo } from 'node:net';

export type MockServerMode = 'vulnerable' | 'hardened';

export interface MockApiServerHandle {
  baseUrl: string;
  requests: Array<{ method: string; path: string }>;
  setMode(mode: MockServerMode): void;
  resetRequests(): void;
  close(): Promise<void>;
}

const VALID_BEARER = 'Bearer valid-live-token-for-tests-only';
const VALID_API_KEY = 'valid-live-api-key-for-tests-only';

// Multi-tenant tokens for Layer 2 (authz-matrix-engine) E2E tests
const TENANT_A_ADMIN_TOKEN = 'tok-tenant-a-admin-live';
const TENANT_A_MEMBER_TOKEN = 'tok-tenant-a-member-live';
const TENANT_B_ADMIN_TOKEN = 'tok-tenant-b-admin-oauth';
const TENANT_B_MEMBER_TOKEN = 'tok-tenant-b-member-live';
const TENANT_A_ID = '11111111-1111-4111-8111-111111111111';

export async function startMockApiServer(
  initialMode: MockServerMode = 'vulnerable',
): Promise<MockApiServerHandle> {
  let mode: MockServerMode = initialMode;
  const requests: Array<{ method: string; path: string }> = [];

  const server = http.createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    requests.push({ method, path: url.pathname });

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString('utf8');

    // Mock OAuth2 client_credentials endpoint
    if (url.pathname === '/oauth/token' && method === 'POST') {
      const form = new URLSearchParams(rawBody);
      if (
        form.get('grant_type') === 'client_credentials' &&
        form.get('client_id') === 'tenant-b-client' &&
        form.get('client_secret') === 'tenant-b-secret-xyz'
      ) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ access_token: TENANT_B_ADMIN_TOKEN, token_type: 'Bearer' }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_client' }));
      return;
    }

    // Mock HTTP login endpoint
    if (url.pathname === '/auth/login' && method === 'POST') {
      const payload = JSON.parse(rawBody || '{}') as { username?: string; password?: string };
      if (payload.username === 'member-a' && payload.password === 'member-a-pass-xyz') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: { accessToken: TENANT_A_MEMBER_TOKEN } }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_credentials' }));
      return;
    }

    const authHeader = req.headers.authorization;
    const apiKeyHeader = req.headers['x-api-key'];

    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }

    if (mode === 'hardened') {
      if (
        url.pathname === '/gateway/profiles' ||
        url.pathname === '/gateway/empty-key' ||
        url.pathname === '/gateway/invalid-key'
      ) {
        if (apiKeyHeader === VALID_API_KEY) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      if (url.pathname === '/v1/idp/health') {
        if (apiKeyHeader === VALID_API_KEY) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'healthy' }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      // Hardened multi-tenant checks for Tenant A routes
      if (url.pathname === `/v1/accounts/${TENANT_A_ID}/users` && method === 'GET') {
        if (
          authHeader === `Bearer ${TENANT_A_ADMIN_TOKEN}` ||
          authHeader === `Bearer ${TENANT_A_MEMBER_TOKEN}` ||
          authHeader === VALID_BEARER
        ) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ users: [{ id: 'u1', email: 'alice@tenant-a.example' }] }));
          return;
        }
        if (
          authHeader === `Bearer ${TENANT_B_ADMIN_TOKEN}` ||
          authHeader === `Bearer ${TENANT_B_MEMBER_TOKEN}`
        ) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'forbidden' }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      if (
        new RegExp(`^/v1/accounts/${TENANT_A_ID}/users/[^/]+$`).test(url.pathname) &&
        method === 'DELETE'
      ) {
        if (authHeader === `Bearer ${TENANT_A_ADMIN_TOKEN}` || authHeader === VALID_BEARER) {
          res.writeHead(204);
          res.end();
          return;
        }
        if (
          authHeader === `Bearer ${TENANT_A_MEMBER_TOKEN}` ||
          authHeader === `Bearer ${TENANT_B_ADMIN_TOKEN}` ||
          authHeader === `Bearer ${TENANT_B_MEMBER_TOKEN}`
        ) {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'forbidden' }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }

      if (authHeader === VALID_BEARER || authHeader === `Bearer ${TENANT_A_ADMIN_TOKEN}`) {
        // Hardened input validation on /v1/search and /v1/notes
        if (url.pathname === '/v1/search' && method === 'GET') {
          const rawUrl = req.url ?? '';
          const q = url.searchParams.get('q') ?? '';
          if (rawUrl.includes('%00') || q.includes('\u0000') || q.length > 50) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid search query' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ results: [] }));
          return;
        }
        if (url.pathname === '/v1/notes' && method === 'POST') {
          let payload: Record<string, unknown>;
          try {
            payload = JSON.parse(rawBody || '{}') as Record<string, unknown>;
          } catch {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid json' }));
            return;
          }
          const title = payload.title;
          const comment = payload.comment;
          const priority = payload.priority;
          if (
            typeof title !== 'string' ||
            title.includes('\u0000') ||
            title.length > 50 ||
            typeof priority !== 'number' ||
            !Number.isInteger(priority) ||
            (comment !== undefined &&
              (typeof comment !== 'string' || comment.includes('\u0000') || comment.length > 2000))
          ) {
            res.writeHead(422, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'validation failed' }));
            return;
          }
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id: 'note-1' }));
          return;
        }

        // Strict path param validation on hardened /v1/orders/{orderId} & /v1/accounts/...
        if (/^\/v1\/orders\/[^/]+$/.test(url.pathname)) {
          const orderId = url.pathname.split('/').pop() ?? '';
          if (!/^\d+$/.test(orderId)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid orderId' }));
            return;
          }
        }
        if ((req.url ?? '').includes('%00') || url.pathname.length > 200) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid path parameter' }));
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    // Vulnerable gateway-style routes (no security declared in gateway-openapi.yaml)
    if (url.pathname === '/gateway/profiles') {
      // Missing gateway API key enforcement on both GET and POST
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ profiles: [{ id: 'p1', name: 'example' }] }));
      return;
    }

    if (url.pathname === '/gateway/empty-key') {
      if (apiKeyHeader === undefined) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'missing api key' }));
        return;
      }
      if (String(apiKeyHeader).trim() === '') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'forbidden' }));
      return;
    }

    if (url.pathname === '/gateway/invalid-key') {
      if (apiKeyHeader === undefined || String(apiKeyHeader).trim() === '') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'missing api key' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    // Vulnerable Layer 3 input routes (still enforce auth for Layer 1 isolation)
    if (url.pathname === '/v1/search' && method === 'GET') {
      if (authHeader !== `Bearer ${TENANT_A_ADMIN_TOKEN}` && authHeader !== VALID_BEARER) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if ((req.url ?? '').includes('%00')) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('PostgreSQL ERROR: invalid byte sequence for encoding UTF8: 0x00');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ results: [] }));
      return;
    }

    if (url.pathname === '/v1/notes' && method === 'POST') {
      if (authHeader !== `Bearer ${TENANT_A_ADMIN_TOKEN}` && authHeader !== VALID_BEARER) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const payload = JSON.parse(rawBody || '{}') as Record<string, unknown>;
      if (typeof payload.priority !== 'number') {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('TypeError: priority must be an integer');
        return;
      }
      if (typeof payload.title === 'string' && payload.title.length > 50) {
        res.writeHead(422, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'title too long' }));
        return;
      }
      // Missing length limit on comment + accepts NUL byte!
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 'note-vuln' }));
      return;
    }

    // Vulnerable mode: reproduces real historical failure classes
    if (/^\/v1\/accounts\/[^/]+\/users$/.test(url.pathname) && method === 'GET') {
      // Tenant B member gets 403 but error leaks tenant A email marker!
      if (authHeader === `Bearer ${TENANT_B_MEMBER_TOKEN}`) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'Tenant mismatch for alice@tenant-a.example',
          }),
        );
        return;
      }
      // Gateway authorizer silently disabled / BOLA fail-open for tenantB_admin too
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ users: [{ id: 'u1', email: 'alice@tenant-a.example' }] }));
      return;
    }

    if (url.pathname === '/v1/idp/health') {
      // Rejects missing header, accepts empty API key!
      if (apiKeyHeader === undefined) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'missing api key' }));
        return;
      }
      if (String(apiKeyHeader).trim() === '') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ idp: 'ok' }));
        return;
      }
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'forbidden' }));
      return;
    }

    if (url.pathname === '/v1/b2b/admin/users') {
      // Fail-open authorizer: rejects missing/empty, accepts invalid Bearer token
      if (!authHeader || authHeader.trim() === '' || authHeader.trim() === 'Bearer') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ admins: ['root@example.com'] }));
      return;
    }

    if (/^\/v1\/orders\/[^/]+$/.test(url.pathname)) {
      // Unauthenticated order endpoint + wildcard CORS with credentials
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
      });
      res.end(JSON.stringify({ orderId: 1, customer: 'Bob' }));
      return;
    }

    if (url.pathname === '/v1/legacy/status') {
      // 500 stack trace + leaked AWS access key
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end(
        'Error: auth failed\n    at AuthHandler.verify (/srv/api/auth.js:91:14)\naws_access_key_id=AKIAIOSFODNN7EXAMPLE',
      );
      return;
    }

    if (/^\/v1\/accounts\/[^/]+\/users\/[^/]+$/.test(url.pathname) && method === 'DELETE') {
      // Mutating endpoint that fails open if probed
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ deleted: true }));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requests,
    setMode(next) {
      mode = next;
    },
    resetRequests() {
      requests.length = 0;
    },
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
