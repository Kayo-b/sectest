import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CredentialResolver } from '../src/auth/resolver.js';
import { extractDotPath } from '../src/auth/providers.js';
import { PluginRegistry } from '../src/engine/registry.js';

describe('CredentialResolver and built-in providers', () => {
  let authServer: http.Server;
  let authBaseUrl: string;
  let oauthCalls = 0;
  let loginCalls = 0;

  beforeAll(async () => {
    authServer = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (req.url === '/oauth/token' && req.method === 'POST') {
        oauthCalls += 1;
        const form = new URLSearchParams(rawBody);
        if (
          form.get('grant_type') === 'client_credentials' &&
          form.get('client_id') === 'cid-1' &&
          form.get('client_secret') === 'csec-super-secret'
        ) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ access_token: 'oauth-token-xyz', token_type: 'Bearer' }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_client', debug: 'Bearer leaked-debug-token' }));
        return;
      }

      if (req.url === '/login' && req.method === 'POST') {
        loginCalls += 1;
        const json = JSON.parse(rawBody) as { username?: string; password?: string };
        if (json.username === 'alice' && json.password === 'pass-123') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ data: { accessToken: 'login-jwt-abc' } }));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad_credentials' }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => authServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = authServer.address() as AddressInfo;
    authBaseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => authServer.close(() => resolve()));
  });

  it('resolves bearer-env, api-key-env (header/query/cookie), and basic-env personas', async () => {
    const resolver = new CredentialResolver({
      personas: {
        bearerUser: {
          type: 'bearer-env',
          env: 'BEARER_TOK',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
        headerKey: {
          type: 'api-key-env',
          in: 'header',
          name: 'X-Api-Key',
          env: 'API_KEY_VAL',
        },
        queryKey: {
          type: 'api-key-env',
          in: 'query',
          name: 'api_key',
          env: 'API_KEY_VAL',
        },
        basicUser: {
          type: 'basic-env',
          usernameEnv: 'BASIC_USER',
          passwordEnv: 'BASIC_PASS',
        },
      },
      env: {
        BEARER_TOK: 'tok-123',
        API_KEY_VAL: 'key-456',
        BASIC_USER: 'admin',
        BASIC_PASS: 's3cr3t',
      },
    });

    expect(await resolver.resolve('bearerUser')).toEqual({
      headers: { Authorization: 'Bearer tok-123' },
    });
    expect(await resolver.resolve('headerKey')).toEqual({
      headers: { 'X-Api-Key': 'key-456' },
    });
    expect(await resolver.resolve('queryKey')).toEqual({
      query: { api_key: 'key-456' },
    });
    expect(await resolver.resolve('basicUser')).toEqual({
      headers: {
        Authorization: `Basic ${Buffer.from('admin:s3cr3t').toString('base64')}`,
      },
    });
  });

  it('exchanges OAuth2 client_credentials and caches concurrent calls to a single HTTP request', async () => {
    oauthCalls = 0;
    const resolver = new CredentialResolver({
      personas: {
        svc: {
          type: 'oauth2-client-credentials',
          tokenUrl: '${AUTH_URL}/oauth/token',
          clientIdEnv: 'CID',
          clientSecretEnv: 'CSEC',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: {
        AUTH_URL: authBaseUrl,
        CID: 'cid-1',
        CSEC: 'csec-super-secret',
      },
    });

    const [a, b, c] = await Promise.all([
      resolver.resolve('svc'),
      resolver.resolve('svc'),
      resolver.resolve('svc'),
    ]);

    expect(oauthCalls).toBe(1);
    expect(a).toEqual({ headers: { Authorization: 'Bearer oauth-token-xyz' } });
    expect(b).toEqual(a);
    expect(c).toEqual(a);
  });

  it('exchanges http-login with bodyEnv and nested tokenPath, and rejects unsafe dot-paths', async () => {
    loginCalls = 0;
    expect(extractDotPath({ a: { b: 'ok' } }, '__proto__.polluted')).toBeUndefined();

    const resolver = new CredentialResolver({
      personas: {
        webUser: {
          type: 'http-login',
          url: '${AUTH_URL}/login',
          method: 'POST',
          body: { username: 'alice' },
          bodyEnv: { password: 'USER_PASS' },
          headers: {},
          tokenPath: 'data.accessToken',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: {
        AUTH_URL: authBaseUrl,
        USER_PASS: 'pass-123',
      },
    });

    const creds = await resolver.resolve('webUser');
    expect(loginCalls).toBe(1);
    expect(creds).toEqual({ headers: { Authorization: 'Bearer login-jwt-abc' } });
  });

  it('fails fast with exit code 2 on missing env var or failed OAuth2 exchange while redacting secrets', async () => {
    const missingEnvResolver = new CredentialResolver({
      personas: {
        broken: {
          type: 'bearer-env',
          env: 'UNSET_PERSONA_TOKEN',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: {},
    });

    await expect(missingEnvResolver.resolve('broken')).rejects.toMatchObject({
      code: 'CREDENTIAL_ENV_MISSING',
      exitCode: 2,
      message: expect.stringContaining('UNSET_PERSONA_TOKEN'),
    });

    const badOAuthResolver = new CredentialResolver({
      personas: {
        badSvc: {
          type: 'oauth2-client-credentials',
          tokenUrl: `${authBaseUrl}/oauth/token`,
          clientIdEnv: 'CID',
          clientSecretEnv: 'CSEC',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: {
        CID: 'cid-1',
        CSEC: 'wrong-secret-value-999',
      },
    });

    try {
      await badOAuthResolver.resolve('badSvc');
      expect.unreachable('Should have failed');
    } catch (err) {
      const msg = (err as Error).message;
      expect(msg).not.toContain('wrong-secret-value-999');
      expect(msg).not.toContain('leaked-debug-token');
      expect(msg).toContain('[REDACTED]');
    }
  });

  it('delegates custom persona types to PluginRegistry custom CredentialProvider', async () => {
    const registry = new PluginRegistry();
    let customCalls = 0;
    registry.registerCredentialProvider({
      type: 'vault-oidc',
      async resolve(_persona, config) {
        customCalls += 1;
        return {
          headers: {
            Authorization: `Bearer vault-${String(config.role ?? 'default')}`,
          },
        };
      },
    });

    const resolver = new CredentialResolver({
      personas: {
        enterpriseAdmin: {
          type: 'custom',
          provider: 'vault-oidc',
          config: { role: 'b2b-admin' },
        },
      },
      customProviders: registry.getCredentialProviders(),
    });

    expect(await resolver.resolve('enterpriseAdmin')).toEqual({
      headers: { Authorization: 'Bearer vault-b2b-admin' },
    });
    expect(await resolver.resolve('enterpriseAdmin')).toEqual({
      headers: { Authorization: 'Bearer vault-b2b-admin' },
    });
    expect(customCalls).toBe(1);
  });

  it('enforces strict TLS on OAuth2 token endpoints', async () => {
    const certDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-auth-tls-'));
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
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'never-reached' }));
    });
    await new Promise<void>((resolve) => tlsServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = tlsServer.address() as AddressInfo;

    try {
      const resolver = new CredentialResolver({
        personas: {
          tlsSvc: {
            type: 'oauth2-client-credentials',
            tokenUrl: `https://127.0.0.1:${addr.port}/oauth/token`,
            clientIdEnv: 'CID',
            clientSecretEnv: 'CSEC',
            headerName: 'Authorization',
            headerPrefix: 'Bearer ',
          },
        },
        env: { CID: 'c', CSEC: 's' },
      });

      await expect(resolver.resolve('tlsSvc')).rejects.toMatchObject({
        code: 'TLS_VERIFICATION_FAILED',
        exitCode: 2,
      });
    } finally {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
      await fs.rm(certDir, { recursive: true, force: true });
    }
  });
});
