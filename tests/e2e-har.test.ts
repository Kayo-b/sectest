import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import type { RunReport } from '../src/engine/types.js';
import { startMockApiServer, type MockApiServerHandle } from './fixtures/mock-api-server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sampleOpenApiPath = path.resolve(__dirname, 'fixtures/sample-openapi.yaml');

describe('E2E Playwright HAR traffic capture, offline audit, shadow routes, and BOLA replay', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;
  let harPath: string;
  let contractPath: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-har-'));
    harPath = path.join(tempDir, 'qa-traffic.har');
    contractPath = path.join(tempDir, 'sectest.yaml');

    const harDoc = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: `${mockServer.baseUrl}/v1/accounts/11111111-1111-4111-8111-111111111111/users`,
              headers: [
                { name: 'Authorization', value: 'Bearer live-qa-recorded-token-777' },
                { name: 'Cookie', value: 'sid=live-qa-cookie-888' },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Content-Type', value: 'application/json' },
                { name: 'Access-Control-Allow-Origin', value: '*' },
                { name: 'Access-Control-Allow-Credentials', value: 'true' },
              ],
              content: { text: '{"users":[{"id":"u1"}]}' },
            },
          },
          {
            request: {
              method: 'GET',
              url: `${mockServer.baseUrl}/v1/shadow/internal-dump`,
              headers: [{ name: 'Authorization', value: 'Bearer live-qa-recorded-token-777' }],
            },
            response: {
              status: 500,
              statusText: 'Internal Server Error',
              headers: [{ name: 'Content-Type', value: 'text/plain' }],
              content: {
                text: 'Error: failed\n    at ExportHandler.run (/srv/app/export.js:55:12)',
              },
            },
          },
        ],
      },
    };
    await fs.writeFile(harPath, JSON.stringify(harDoc), 'utf8');

    await fs.writeFile(
      contractPath,
      `
target:
  name: b2b-har-target
  openapi: ${sampleOpenApiPath}
  baseUrl: \${MOCK_URL}
personas:
  tenantB_admin:
    type: oauth2-client-credentials
    tokenUrl: \${MOCK_URL}/oauth/token
    clientIdEnv: OAUTH_CLIENT_ID
    clientSecretEnv: OAUTH_CLIENT_SECRET
har:
  detectShadowEndpoints: true
  replayUnauthenticated: true
  replayAsPersonas: [tenantB_admin]
`,
      'utf8',
    );
  });

  afterAll(async () => {
    await mockServer.close();
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('runs zero-request offline passive + shadow audit on --stage prod --layers har without replaying', async () => {
    mockServer.resetRequests();
    const out: string[] = [];
    const code = await runCli(
      ['run', '-c', contractPath, '--stage', 'prod', '--layers', 'har', '--har', harPath, '--format', 'json'],
      {
        stdout: (t) => out.push(t),
        stderr: () => {},
        env: { MOCK_URL: mockServer.baseUrl },
      },
    );

    // Zero live HTTP requests issued in prod!
    expect(mockServer.requests).toEqual([]);
    // High CORS finding in HAR causes exit 1
    expect(code).toBe(1);

    const report = JSON.parse(out.join('\n')) as RunReport;
    const rules = new Set(report.findings.map((f) => f.ruleId));
    expect(rules.has('har.shadow-endpoint')).toBe(true);
    expect(rules.has('hygiene.cors-wildcard-credentials')).toBe(true);
    expect(rules.has('hygiene.stack-trace-leak')).toBe(true);
    expect(rules.has('har.replay-unauthenticated-access')).toBe(false);
    expect(rules.has('har.replay-cross-persona-access')).toBe(false);

    // Zero raw HAR secrets in output
    const rawOut = out.join('\n');
    expect(rawOut).not.toContain('live-qa-recorded-token-777');
    expect(rawOut).not.toContain('live-qa-cookie-888');
  });

  it('replays recorded authenticated traffic unauthenticated and as Tenant B in test stage to catch BOLA/IDOR', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const sarifOut = path.join(tempDir, 'har.sarif');
    const jsonOut = path.join(tempDir, 'har.json');
    const env = {
      MOCK_URL: mockServer.baseUrl,
      OAUTH_CLIENT_ID: 'tenant-b-client',
      OAUTH_CLIENT_SECRET: 'tenant-b-secret-xyz',
    };

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--layers', 'har', '--har', harPath, '--format', 'json', '-o', jsonOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--layers', 'har', '--har', harPath, '--format', 'sarif', '-o', sarifOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    const [jsonText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);

    const report = JSON.parse(jsonText) as RunReport;
    const rules = new Set(report.findings.map((f) => f.ruleId));
    expect(rules.has('har.replay-unauthenticated-access')).toBe(true);
    expect(rules.has('har.replay-cross-persona-access')).toBe(true);
    expect(rules.has('har.shadow-endpoint')).toBe(true);

    for (const text of [jsonText, sarifText]) {
      expect(text).not.toContain('live-qa-recorded-token-777');
      expect(text).not.toContain('live-qa-cookie-888');
      expect(text).not.toContain('tenant-b-secret-xyz');
      expect(text).not.toContain('tok-tenant-b-admin-oauth');
    }
  });
});
