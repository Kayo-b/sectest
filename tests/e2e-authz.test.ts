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

describe('E2E Layer 2 authorization matrix against multi-tenant mock server', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;
  let hardenedOpenApiPath: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-authz-'));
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

  function buildAuthzContractYaml(openApiPath: string, extraBaseline = ''): string {
    return `
target:
  name: b2b-multi-tenant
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
  tenantA_member:
    type: http-login
    url: \${MOCK_URL}/auth/login
    body:
      username: member-a
    bodyEnv:
      password: PASS_A_MEMBER
    tokenPath: data.accessToken
    tenant: tenantA
    role: member
  tenantB_admin:
    type: oauth2-client-credentials
    tokenUrl: \${MOCK_URL}/oauth/token
    clientIdEnv: OAUTH_CLIENT_ID
    clientSecretEnv: OAUTH_CLIENT_SECRET
    tenant: tenantB
    role: admin
  tenantB_member:
    type: bearer-env
    env: TOK_B_MEMBER
    tenant: tenantB
    role: member
authz:
  reportUnmappedOperations: true
  tenants:
    tenantA:
      params:
        accountId: "11111111-1111-4111-8111-111111111111"
        userId: "u1"
      forbiddenLeakMarkers:
        - "alice@tenant-a.example"
  rules:
    - operationId: listAccountUsers
      targetTenant: tenantA
      allow: [tenantA_admin]
      deny:
        - persona: tenantB_admin
          classification: cross-tenant
        - persona: tenantB_member
          classification: cross-tenant
    - operationId: deleteAccountUser
      targetTenant: tenantA
      allow: [tenantA_admin]
      deny:
        - persona: tenantA_member
          classification: privilege-escalation
        - persona: tenantB_admin
          classification: cross-tenant
${extraBaseline}
`;
  }

  const secretEnv = () => ({
    MOCK_URL: mockServer.baseUrl,
    TOK_A_ADMIN: 'tok-tenant-a-admin-live',
    PASS_A_MEMBER: 'member-a-pass-xyz',
    OAUTH_CLIENT_ID: 'tenant-b-client',
    OAUTH_CLIENT_SECRET: 'tenant-b-secret-xyz',
    TOK_B_MEMBER: 'tok-tenant-b-member-live',
  });

  it('detects BOLA, BFLA, 403 leak markers, and unmapped ops with zero raw secrets across all 4 formats', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const contractPath = path.join(tempDir, 'vuln-authz.yaml');
    await fs.writeFile(contractPath, buildAuthzContractYaml(sampleOpenApiPath), 'utf8');

    const jsonOut = path.join(tempDir, 'authz.json');
    const junitOut = path.join(tempDir, 'authz.xml');
    const sarifOut = path.join(tempDir, 'authz.sarif');

    const cliLines: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'test', '--layers', 'authz'], {
        stdout: (t) => cliLines.push(t),
        stderr: () => {},
        env: secretEnv(),
      }),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--layers', 'authz', '--format', 'json', '-o', jsonOut],
        { stdout: () => {}, stderr: () => {}, env: secretEnv() },
      ),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--layers', 'authz', '--format', 'junit', '-o', junitOut],
        { stdout: () => {}, stderr: () => {}, env: secretEnv() },
      ),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--layers', 'authz', '--format', 'sarif', '-o', sarifOut],
        { stdout: () => {}, stderr: () => {}, env: secretEnv() },
      ),
    ).toBe(1);

    const [jsonText, junitText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);
    const cliText = cliLines.join('\n');

    const report = JSON.parse(jsonText) as RunReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has('authz.cross-tenant-access')).toBe(true);
    expect(ruleIds.has('authz.privilege-escalation')).toBe(true);
    expect(ruleIds.has('authz.cross-tenant-data-leak')).toBe(true);
    expect(ruleIds.has('authz.unmapped-operation')).toBe(true);

    // Every raw token, password, and OAuth client secret MUST be absent from all output formats
    const secrets = [
      'tok-tenant-a-admin-live',
      'tok-tenant-a-member-live',
      'tok-tenant-b-admin-oauth',
      'tok-tenant-b-member-live',
      'member-a-pass-xyz',
      'tenant-b-secret-xyz',
    ];
    for (const output of [cliText, jsonText, junitText, sarifText]) {
      for (const s of secrets) {
        expect(output).not.toContain(s);
      }
    }
  });

  it('refuses --stage prod --layers authz with exit code 2 and zero HTTP requests', async () => {
    mockServer.resetRequests();
    const contractPath = path.join(tempDir, 'prod-reject.yaml');
    await fs.writeFile(contractPath, buildAuthzContractYaml(sampleOpenApiPath), 'utf8');

    const stderr: string[] = [];
    const code = await runCli(
      ['run', '-c', contractPath, '--stage', 'prod', '--layers', 'authz'],
      {
        stdout: () => {},
        stderr: (t) => stderr.push(t),
        env: { MOCK_URL: mockServer.baseUrl },
      },
    );

    expect(code).toBe(2);
    expect(stderr.join('\n')).toContain('STAGE_CHECK_NOT_ALLOWED');
    expect(mockServer.requests).toEqual([]);
  });

  it('supports persona-scoped baselining and exits 0 against hardened multi-tenant API via compiled CLI', async () => {
    mockServer.setMode('vulnerable');
    const baselinedPath = path.join(tempDir, 'baselined-authz.yaml');
    await fs.writeFile(
      baselinedPath,
      buildAuthzContractYaml(
        sampleOpenApiPath,
        `
baseline:
  - ruleId: authz.cross-tenant-access
    operationId: listAccountUsers
    persona: tenantB_admin
    reason: SEC-201
    expires: "2027-06-01"
  - ruleId: authz.cross-tenant-data-leak
    operationId: listAccountUsers
    persona: tenantB_member
    reason: SEC-202
    expires: "2027-06-01"
  - ruleId: authz.privilege-escalation
    operationId: deleteAccountUser
    persona: tenantA_member
    reason: SEC-203
    expires: "2027-06-01"
  - ruleId: authz.cross-tenant-access
    operationId: deleteAccountUser
    persona: tenantB_admin
    reason: SEC-204
    expires: "2027-06-01"
`,
      ),
      'utf8',
    );

    expect(
      await runCli(['run', '-c', baselinedPath, '--stage', 'test', '--layers', 'authz'], {
        stdout: () => {},
        stderr: () => {},
        env: secretEnv(),
        now: new Date('2026-12-09T12:00:00Z'),
      }),
    ).toBe(0);

    // Hardened multi-tenant API passes both Layer 1 and Layer 2 via compiled CLI binary
    mockServer.setMode('hardened');
    const hardenedPath = path.join(tempDir, 'hardened-authz.yaml');
    await fs.writeFile(hardenedPath, buildAuthzContractYaml(hardenedOpenApiPath), 'utf8');

    const distCli = path.resolve(__dirname, '../dist/cli/index.js');
    const { stdout } = await execFileAsync(
      process.execPath,
      [distCli, 'run', '-c', hardenedPath, '--stage', 'test', '--layers', 'auth,authz'],
      {
        env: { ...process.env, ...secretEnv() },
        encoding: 'utf8',
      },
    );
    expect(stdout).toContain('Result: PASS (exit 0)');
  });
});
