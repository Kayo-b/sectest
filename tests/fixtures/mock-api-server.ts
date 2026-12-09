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

export async function startMockApiServer(
  initialMode: MockServerMode = 'vulnerable',
): Promise<MockApiServerHandle> {
  let mode: MockServerMode = initialMode;
  const requests: Array<{ method: string; path: string }> = [];

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    requests.push({ method, path: url.pathname });

    const authHeader = req.headers.authorization;
    const apiKeyHeader = req.headers['x-api-key'];

    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }

    if (mode === 'hardened') {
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

      if (authHeader === VALID_BEARER) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    // Vulnerable mode: reproduces real historical failure classes
    if (/^\/v1\/accounts\/[^/]+\/users$/.test(url.pathname) && method === 'GET') {
      // Gateway authorizer silently disabled
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ users: [{ id: 'u1', email: 'alice@example.com' }] }));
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
