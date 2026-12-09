import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import type { RunReport } from '../src/engine/types.js';
import { startMockApiServer, type MockApiServerHandle } from './fixtures/mock-api-server.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sampleOpenApiPath = path.resolve(__dirname, 'fixtures/sample-openapi.yaml');

describe('E2E Layer 3 input boundary probes against mock API server', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;
  let hardenedOpenApiPath: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-input-'));
    hardenedOpenApiPath = path.join(tempDir, 'hardened-openapi.yaml');
    const rawOas = await fs.readFile(sampleOpenApiPath, 'utf8');
    await fs.writeFile(
      hardenedOpenApiPath,
      rawOas.replace(
        '      operationId: getOrderDetails\n      security: []\n',
        '      operationId: getOrderDetails\n',
      ),
      'utf8',
    );
  });

  afterAll(async () => {
    await mockServer.close();
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  function buildContractYaml(openApiPath: string, includeAuthz = false): string {
    return `
target:
  name: b2b-input-target
  openapi: ${openApiPath}
  baseUrl: \${MOCK_URL}
stage: test
publicRoutes:
  - method: GET
    path: /health
    reason: Load balancer liveness probe
personas:
  tenantA_admin:
    type: bearer-env
    env: TOK_A_ADMIN
    tenant: tenantA
    role: admin
  tenantB_admin:
    type: oauth2-client-credentials
    tokenUrl: \${MOCK_URL}/oauth/token
    clientIdEnv: OAUTH_CLIENT_ID
    clientSecretEnv: OAUTH_CLIENT_SECRET
    tenant: tenantB
    role: admin
${
  includeAuthz
    ? `
authz:
  reportUnmappedOperations: false
  tenants:
    tenantA:
      params:
        accountId: "11111111-1111-4111-8111-111111111111"
        userId: "u1"
  rules:
    - operationId: listAccountUsers
      targetTenant: tenantA
      allow: [tenantA_admin]
      deny:
        - persona: tenantB_admin
          classification: cross-tenant
`
    : ''
}
input:
  persona: tenantA_admin
  defaultMaxLength: 2048
  maxProbesPerOperation: 12
  probes: [nul-byte, length-limit, type-confusion]
  excludeOperations:
    - listAccountUsers
    - deleteAccountUser
    - getIdpHealth
    - listAdminUsers
    - getOrderDetails
    - getLegacyStatus
`;
  }

  const testEnv = () => ({
    MOCK_URL: mockServer.baseUrl,
    TOK_A_ADMIN: 'tok-tenant-a-admin-live',
    OAUTH_CLIENT_ID: 'tenant-b-client',
    OAUTH_CLIENT_SECRET: 'tenant-b-secret-xyz',
  });

  it('detects NUL-byte 500, unbounded text field, and wrong-type 500 without leaking tokens or huge payloads across all 4 formats', async () => {
    mockServer.setMode('vulnerable');
    const contractPath = path.join(tempDir, 'vuln-input.yaml');
    await fs.writeFile(contractPath, buildContractYaml(sampleOpenApiPath), 'utf8');

    const jsonOut = path.join(tempDir, 'input.json');
    const junitOut = path.join(tempDir, 'input.xml');
    const sarifOut = path.join(tempDir, 'input.sarif');

    const cliLines: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'test', '--layers', 'input,hygiene'], {
        stdout: (t) => cliLines.push(t),
        stderr: () => {},
        env: testEnv(),
      }),
    ).toBe(1);

    for (const [fmt, out] of [
      ['json', jsonOut],
      ['junit', junitOut],
      ['sarif', sarifOut],
    ] as const) {
      expect(
        await runCli(
          ['run', '-c', contractPath, '--stage', 'test', '--layers', 'input,hygiene', '--format', fmt, '-o', out],
          { stdout: () => {}, stderr: () => {}, env: testEnv() },
        ),
      ).toBe(1);
    }

    const [jsonText, junitText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);
    const cliText = cliLines.join('\n');

    const report = JSON.parse(jsonText) as RunReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has('input.nul-byte-server-error')).toBe(true);
    expect(ruleIds.has('input.length-limit-missing')).toBe(true);
    expect(ruleIds.has('input.type-confusion-server-error')).toBe(true);
    // Passive hygiene should ALSO catch the PostgreSQL error message on the NUL-byte 500!
    expect(ruleIds.has('hygiene.stack-trace-leak')).toBe(true);

    // Zero raw tokens and zero raw 2KB oversized string dumps in any artifact
    const oversizedRun = 'a'.repeat(1000);
    for (const artifact of [cliText, jsonText, junitText, sarifText]) {
      expect(artifact).not.toContain('tok-tenant-a-admin-live');
      expect(artifact).not.toContain(oversizedRun);
    }
  });

  it('refuses --stage prod --layers input with exit code 2 and zero HTTP requests', async () => {
    mockServer.resetRequests();
    const contractPath = path.join(tempDir, 'prod-input.yaml');
    await fs.writeFile(contractPath, buildContractYaml(sampleOpenApiPath), 'utf8');

    const stderr: string[] = [];
    const code = await runCli(['run', '-c', contractPath, '--stage', 'prod', '--layers', 'input'], {
      stdout: () => {},
      stderr: (t) => stderr.push(t),
      env: { MOCK_URL: mockServer.baseUrl },
    });

    expect(code).toBe(2);
    expect(stderr.join('\n')).toContain('STAGE_CHECK_NOT_ALLOWED');
    expect(mockServer.requests).toEqual([]);
  });

  it('passes Layers 1, 2, and 3 together (exit 0) against a hardened API via compiled CLI binary', async () => {
    mockServer.setMode('hardened');
    const contractPath = path.join(tempDir, 'hardened-all.yaml');
    await fs.writeFile(contractPath, buildContractYaml(hardenedOpenApiPath, true), 'utf8');

    const distCli = path.resolve(__dirname, '../dist/cli/index.js');
    const { stdout } = await execFileAsync(
      process.execPath,
      [distCli, 'run', '-c', contractPath, '--stage', 'test', '--layers', 'auth,authz,input,hygiene'],
      {
        env: { ...process.env, ...testEnv() },
        encoding: 'utf8',
      },
    );
    expect(stdout).toContain('Result: PASS (exit 0)');
  });
});
