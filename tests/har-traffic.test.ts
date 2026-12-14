import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadDomainContract } from '../src/config/loader.js';
import { loadHarTraffic } from '../src/har/loader.js';
import { REDACTED } from '../src/http/redactor.js';
import type { TargetSurface } from '../src/surface/types.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-har-unit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const surface: TargetSurface = {
  targetName: 'demo',
  baseUrl: 'https://api.example.com',
  openApiPath: 'inline.yaml',
  openApiVersion: '3.0.3',
  securitySchemes: {},
  operations: [
    {
      method: 'GET',
      pathTemplate: '/v1/accounts/{accountId}/users',
      resolvedPath: '/v1/accounts/00000000-0000-4000-8000-000000000001/users',
      operationId: 'listAccountUsers',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: false,
      parameters: [],
      tags: [],
    },
  ],
};

describe('HAR 1.2 loader and schema', () => {
  it('filters out-of-scope hosts and static assets, detects shadow routes, and redacts live credentials', async () => {
    const dir = await makeTempDir();
    const harPath = path.join(dir, 'qa.har');
    const harDoc = {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: 'https://cdn.other.example/app.js', headers: [] },
            response: { status: 200, statusText: 'OK', headers: [] },
          },
          {
            request: { method: 'GET', url: 'https://api.example.com/assets/logo.png', headers: [] },
            response: { status: 200, statusText: 'OK', headers: [] },
          },
          {
            request: {
              method: 'GET',
              url: 'https://api.example.com/v1/accounts/11111111-1111-4111-8111-111111111111/users?token=live-q-token',
              headers: [
                { name: 'Authorization', value: 'Bearer live-qa-jwt-123' },
                { name: 'Cookie', value: 'sid=live-cookie-999' },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              content: { text: '{"users":[]}' },
            },
          },
          {
            request: {
              method: 'GET',
              url: 'https://api.example.com/v1/internal/shadow-export',
              headers: [{ name: 'Authorization', value: 'Bearer live-qa-jwt-123' }],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [],
              content: { text: '{"rows":10}' },
            },
          },
        ],
      },
    };
    await fs.writeFile(harPath, JSON.stringify(harDoc), 'utf8');

    const summary = await loadHarTraffic(harPath, surface);
    expect(summary.totalEntries).toBe(4);
    expect(summary.inScopeEntries).toBe(2);
    expect(summary.shadowEndpoints).toEqual([
      { method: 'GET', path: '/v1/internal/shadow-export' },
    ]);

    const usersEntry = summary.entries[0]!;
    expect(usersEntry.isShadowEndpoint).toBe(false);
    expect(usersEntry.matchedOperation?.operationId).toBe('listAccountUsers');
    expect(usersEntry.hadAuthentication).toBe(true);
    expect(usersEntry.replayPath).toBe('/v1/accounts/11111111-1111-4111-8111-111111111111/users');
    expect(usersEntry.exchange.request.headers.authorization).toBe(REDACTED);
    expect(usersEntry.exchange.request.headers.cookie).toBe(REDACTED);
    expect(usersEntry.exchange.request.url).not.toContain('live-q-token');
    expect(JSON.stringify(usersEntry.exchange)).not.toContain('live-qa-jwt-123');
    expect(JSON.stringify(usersEntry.exchange)).not.toContain('live-cookie-999');
  });

  it('rejects unknown har.replayAsPersonas during contract validation', async () => {
    const dir = await makeTempDir();
    const cfgPath = path.join(dir, 'sectest.yaml');
    await fs.writeFile(
      cfgPath,
      `
target:
  name: demo
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
har:
  replayAsPersonas: [ghost_persona]
`,
      'utf8',
    );

    await expect(loadDomainContract(cfgPath, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringContaining('ghost_persona'),
    });
  });
});
