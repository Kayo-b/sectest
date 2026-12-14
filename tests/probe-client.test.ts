import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ProbeClient } from '../src/http/probe-client.js';
import { REDACTED, redactHeaders, redactText, redactUrl } from '../src/http/redactor.js';
import type { SurfaceOperation } from '../src/surface/types.js';
import type { PassiveInspector, RawFinding } from '../src/engine/types.js';

const sampleOp: SurfaceOperation = {
  method: 'GET',
  pathTemplate: '/users',
  resolvedPath: '/users',
  effectiveSecurity: [],
  effectiveAuth: { source: 'spec', schemes: [] },
  isDeclaredPublic: false,
  parameters: [],
  tags: [],
};

describe('redactor', () => {
  it('redacts sensitive headers, query parameters, and secret patterns', () => {
    const headers = redactHeaders({
      Authorization: 'Bearer super-secret-jwt-value',
      'X-Api-Key': 'live_key_12345',
      Cookie: 'session=abc123',
      'Set-Cookie': 'session=xyz789; HttpOnly',
      'X-Request-Id': 'req-42',
    });

    expect(headers.Authorization).toBe(REDACTED);
    expect(headers['X-Api-Key']).toBe(REDACTED);
    expect(headers.Cookie).toBe(REDACTED);
    expect(headers['Set-Cookie']).toBe(REDACTED);
    expect(headers['X-Request-Id']).toBe('req-42');

    const safeUrl = redactUrl('https://api.example.com/v1/data?api_key=secret123&page=1');
    expect(safeUrl).not.toContain('secret123');
    expect(safeUrl).toContain('page=1');

    const safeBody = redactText(
      'key=AKIAIOSFODNN7EXAMPLE token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234',
    );
    expect(safeBody).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(safeBody).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(safeBody).toContain(REDACTED);
  });
});

describe('ProbeClient', () => {
  let httpServer: http.Server;
  let httpBaseUrl: string;
  let receivedPaths: string[] = [];

  beforeAll(async () => {
    httpServer = http.createServer((req, res) => {
      receivedPaths.push(`${req.method} ${req.url}`);
      if (req.url?.startsWith('/redirect')) {
        res.writeHead(302, { Location: '/login' });
        res.end();
        return;
      }
      if (req.url?.startsWith('/slow')) {
        setTimeout(() => {
          res.writeHead(200);
          res.end('late');
        }, 500);
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Set-Cookie': 'sid=raw-cookie-val',
      });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => {
      httpServer.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = httpServer.address() as AddressInfo;
    httpBaseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  });

  it('blocks mutating HTTP methods in prod stage before sending network traffic', async () => {
    receivedPaths = [];
    const client = new ProbeClient({ baseUrl: httpBaseUrl, stage: 'prod' });

    await expect(
      client.send({
        method: 'DELETE',
        path: '/users/1',
        operation: { ...sampleOp, method: 'DELETE' },
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_GUARDRAIL_VIOLATION',
      exitCode: 2,
    });

    expect(receivedPaths).toEqual([]);
  });

  it('does not follow 3xx redirects and redacts request/response headers', async () => {
    receivedPaths = [];
    const client = new ProbeClient({ baseUrl: httpBaseUrl, stage: 'prod' });

    const exchange = await client.send({
      method: 'GET',
      path: '/redirect',
      headers: { Authorization: 'Bearer secret-probe-value' },
      operation: sampleOp,
    });

    expect(exchange.response.status).toBe(302);
    expect(receivedPaths).toEqual(['GET /redirect']);
    expect(exchange.request.headers.Authorization).toBe(REDACTED);
  });

  it('preserves raw %00 in path and rawQuery without double-encoding while redacting secret query keys', async () => {
    receivedPaths = [];
    const client = new ProbeClient({ baseUrl: httpBaseUrl, stage: 'test' });

    const exchange = await client.send({
      method: 'GET',
      path: '/search/probe%00seg',
      query: { api_key: 'secret-query-key' },
      rawQuery: 'q=probe%00test',
      operation: sampleOp,
    });

    expect(receivedPaths[0]).toContain('/search/probe%00seg');
    expect(receivedPaths[0]).toContain('q=probe%00test');
    expect(receivedPaths[0]).not.toContain('%2500');
    expect(exchange.request.url).not.toContain('secret-query-key');
  });

  it('invokes passive inspectors automatically on every response', async () => {
    const collected: RawFinding[] = [];
    const mockInspector: PassiveInspector = {
      id: 'hygiene.test-mock',
      layer: 'hygiene',
      description: 'mock',
      inspect: () => [
        {
          ruleId: 'hygiene.test-mock',
          layer: 'hygiene',
          severity: 'low',
          operation: { method: 'GET', path: '/users' },
          message: 'mock hit',
          remediation: 'fix',
          evidence: {},
          tags: [],
        },
      ],
    };

    const client = new ProbeClient({
      baseUrl: httpBaseUrl,
      stage: 'prod',
      passiveInspectors: [mockInspector],
      onPassiveFindings: (f) => collected.push(...f),
    });

    const exchange = await client.send({
      method: 'GET',
      path: '/ok',
      operation: sampleOp,
    });

    expect(exchange.response.headers['set-cookie']).toBe(REDACTED);
    expect(collected).toHaveLength(1);
    expect(collected[0]?.ruleId).toBe('hygiene.test-mock');
  });

  it('fails cleanly on request timeout', async () => {
    const client = new ProbeClient({
      baseUrl: httpBaseUrl,
      stage: 'prod',
      timeoutMs: 80,
    });

    await expect(
      client.send({ method: 'GET', path: '/slow', operation: sampleOp }),
    ).rejects.toMatchObject({
      code: 'TRANSPORT_ERROR',
      exitCode: 2,
    });
  });

  it('enforces strict TLS verification against a self-signed HTTPS server', async () => {
    const certDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-tls-'));
    const keyPath = path.join(certDir, 'key.pem');
    const certPath = path.join(certDir, 'cert.pem');

    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-subj',
        '/CN=127.0.0.1',
      ],
      { stdio: 'ignore' },
    );

    const [key, cert] = await Promise.all([
      fs.readFile(keyPath, 'utf8'),
      fs.readFile(certPath, 'utf8'),
    ]);

    const tlsServer = https.createServer({ key, cert }, (_req, res) => {
      res.writeHead(200);
      res.end('ok');
    });

    await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = tlsServer.address() as AddressInfo;

    try {
      const client = new ProbeClient({
        baseUrl: `https://127.0.0.1:${addr.port}`,
        stage: 'prod',
      });

      await expect(
        client.send({ method: 'GET', path: '/secure', operation: sampleOp }),
      ).rejects.toMatchObject({
        code: 'TLS_VERIFICATION_FAILED',
        exitCode: 2,
      });
    } finally {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      await fs.rm(certDir, { recursive: true, force: true });
    }
  });
});
