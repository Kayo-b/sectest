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
const hardenedOpenApiPath = path.resolve(__dirname, 'fixtures/hardened-openapi.yaml');

describe('E2E security harness against local mock API server', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-'));

    // Hardened OpenAPI variant where /v1/orders/{orderId} properly declares security
    const rawOas = await fs.readFile(sampleOpenApiPath, 'utf8');
    const hardenedOas = rawOas.replace(
      '      operationId: getOrderDetails\n      security: []\n',
      '      operationId: getOrderDetails\n',
    );
    await fs.writeFile(hardenedOpenApiPath, hardenedOas, 'utf8');
  });

  afterAll(async () => {
    await mockServer.close();
    await fs.rm(tempDir, { recursive: true, force: true });
    await fs.rm(hardenedOpenApiPath, { force: true });
  });

  async function writeContract(name: string, yamlBody: string): Promise<string> {
    const file = path.join(tempDir, `${name}.yaml`);
    await fs.writeFile(file, yamlBody, 'utf8');
    return file;
  }

  it('catches all vulnerable routes in prod without hitting DELETE and redacts all secrets across all 4 formats', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const contractPath = await writeContract(
      'vuln-prod',
      `
target:
  name: b2b-candidate
  openapi: ${sampleOpenApiPath}
  baseUrl: \${MOCK_URL}
publicRoutes:
  - method: GET
    path: /health
    reason: Load balancer liveness probe
`,
    );

    const jsonOut = path.join(tempDir, 'prod.json');
    const junitOut = path.join(tempDir, 'prod.xml');
    const sarifOut = path.join(tempDir, 'prod.sarif');

    const cliLines: string[] = [];
    const cliCode = await runCli(['run', '-c', contractPath, '--stage', 'prod'], {
      stdout: (t) => cliLines.push(t),
      stderr: () => {},
      env: { MOCK_URL: mockServer.baseUrl },
    });
    expect(cliCode).toBe(1);

    // Mutating DELETE and POST must NEVER be called in prod stage
    expect(mockServer.requests.some((r) => r.method === 'DELETE' || r.method === 'POST')).toBe(
      false,
    );

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'prod', '--format', 'json', '-o', jsonOut],
        { stdout: () => {}, stderr: () => {}, env: { MOCK_URL: mockServer.baseUrl } },
      ),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'prod', '--format', 'junit', '-o', junitOut],
        { stdout: () => {}, stderr: () => {}, env: { MOCK_URL: mockServer.baseUrl } },
      ),
    ).toBe(1);

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'prod', '--format', 'sarif', '-o', sarifOut],
        { stdout: () => {}, stderr: () => {}, env: { MOCK_URL: mockServer.baseUrl } },
      ),
    ).toBe(1);

    const [jsonText, junitText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);
    const cliText = cliLines.join('\n');

    const report = JSON.parse(jsonText) as RunReport;
    expect(report.summary.skippedOperations).toBe(2);

    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has('auth.missing-credential')).toBe(true);
    expect(ruleIds.has('auth.empty-credential-accepted')).toBe(true);
    expect(ruleIds.has('auth.invalid-credential-accepted')).toBe(true);
    expect(ruleIds.has('auth.undeclared-public-route')).toBe(true);
    expect(ruleIds.has('auth.error-on-unauthenticated')).toBe(true);
    expect(ruleIds.has('hygiene.stack-trace-leak')).toBe(true);
    expect(ruleIds.has('hygiene.cors-wildcard-credentials')).toBe(true);
    expect(ruleIds.has('hygiene.secret-in-response')).toBe(true);

    // Confirm zero raw secrets or probe credentials leak into ANY output format
    const rawSecrets = [
      'AKIAIOSFODNN7EXAMPLE',
      'invalidsignature000000',
      'sectest-invalid-key-00000000',
    ];
    for (const artifact of [cliText, jsonText, junitText, sarifText]) {
      for (const secret of rawSecrets) {
        expect(artifact).not.toContain(secret);
      }
    }

    const sarif = JSON.parse(sarifText) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results.length).toBe(report.findings.length);
  });

  it('probes mutating DELETE operation in test stage', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const contractPath = await writeContract(
      'vuln-test',
      `
target:
  name: b2b-candidate
  openapi: ${sampleOpenApiPath}
  baseUrl: \${MOCK_URL}
stage: test
publicRoutes:
  - method: GET
    path: /health
    reason: Liveness probe
`,
    );

    const out: string[] = [];
    const code = await runCli(['run', '-c', contractPath, '--format', 'json'], {
      stdout: (t) => out.push(t),
      stderr: () => {},
      env: { MOCK_URL: mockServer.baseUrl },
    });

    expect(code).toBe(1);
    expect(mockServer.requests.some((r) => r.method === 'DELETE')).toBe(true);

    const report = JSON.parse(out.join('\n')) as RunReport;
    expect(report.summary.skippedOperations).toBe(0);
    expect(
      report.findings.some(
        (f) => f.ruleId === 'auth.missing-credential' && f.operation.method === 'DELETE',
      ),
    ).toBe(true);
  });

  it('respects active baselines and alerts when baselines expire', async () => {
    mockServer.setMode('vulnerable');
    const contractPath = await writeContract(
      'baselined',
      `
target:
  name: b2b-baselined
  openapi: ${sampleOpenApiPath}
  baseUrl: \${MOCK_URL}
stage: prod
publicRoutes:
  - method: GET
    path: /health
    reason: Liveness probe
baseline:
  - ruleId: auth.missing-credential
    operationId: listAccountUsers
    reason: SEC-1
    expires: "2027-06-01"
  - ruleId: auth.empty-credential-accepted
    operationId: listAccountUsers
    reason: SEC-1
    expires: "2027-06-01"
  - ruleId: auth.invalid-credential-accepted
    operationId: listAccountUsers
    reason: SEC-1
    expires: "2027-06-01"
  - ruleId: auth.empty-credential-accepted
    operationId: getIdpHealth
    reason: SEC-2
    expires: "2027-06-01"
  - ruleId: auth.invalid-credential-accepted
    operationId: listAdminUsers
    reason: SEC-3
    expires: "2027-06-01"
  - ruleId: auth.undeclared-public-route
    operationId: getOrderDetails
    reason: SEC-4
    expires: "2027-06-01"
  - ruleId: auth.missing-credential
    operationId: getOrderDetails
    reason: SEC-4
    expires: "2027-06-01"
  - ruleId: hygiene.cors-wildcard-credentials
    operationId: getOrderDetails
    reason: SEC-4
    expires: "2027-06-01"
  - ruleId: auth.error-on-unauthenticated
    operationId: getLegacyStatus
    reason: SEC-5
    expires: "2027-06-01"
  - ruleId: hygiene.secret-in-response
    operationId: getLegacyStatus
    reason: SEC-5
    expires: "2027-06-01"
policy:
  failOn: high
`,
    );

    const activeOut: string[] = [];
    const activeCode = await runCli(['run', '-c', contractPath, '--format', 'json'], {
      stdout: (t) => activeOut.push(t),
      stderr: () => {},
      env: { MOCK_URL: mockServer.baseUrl },
      now: new Date('2026-12-09T12:00:00Z'),
    });
    expect(activeCode).toBe(0);
    const activeReport = JSON.parse(activeOut.join('\n')) as RunReport;
    expect(activeReport.summary.suppressedFindings).toBeGreaterThanOrEqual(8);
    expect(activeReport.warnings).toEqual([]);

    // Same contract evaluated after baseline expiry must fail with warnings!
    const expiredOut: string[] = [];
    const expiredCode = await runCli(['run', '-c', contractPath, '--format', 'json'], {
      stdout: (t) => expiredOut.push(t),
      stderr: () => {},
      env: { MOCK_URL: mockServer.baseUrl },
      now: new Date('2027-06-02T12:00:00Z'),
    });
    expect(expiredCode).toBe(1);
    const expiredReport = JSON.parse(expiredOut.join('\n')) as RunReport;
    expect(expiredReport.warnings.length).toBeGreaterThan(0);
    expect(expiredReport.summary.activeFindings).toBeGreaterThan(0);
  });

  it('passes with exit code 0 against a hardened API in both prod and test stages (and via compiled CLI binary)', async () => {
    mockServer.setMode('hardened');
    const contractPath = await writeContract(
      'hardened',
      `
target:
  name: b2b-hardened
  openapi: ${hardenedOpenApiPath}
  baseUrl: \${MOCK_URL}
publicRoutes:
  - method: GET
    path: /health
    reason: Liveness probe
`,
    );

    for (const stage of ['prod', 'test'] as const) {
      const out: string[] = [];
      const code = await runCli(['run', '-c', contractPath, '--stage', stage, '--format', 'json'], {
        stdout: (t) => out.push(t),
        stderr: () => {},
        env: { MOCK_URL: mockServer.baseUrl },
      });
      expect(code).toBe(0);
      const report = JSON.parse(out.join('\n')) as RunReport;
      expect(report.summary.activeFindings).toBe(0);
    }

    // Smoke-run compiled dist/cli/index.js in a real Node child process
    const distCli = path.resolve(__dirname, '../dist/cli/index.js');
    const { stdout } = await execFileAsync(
      process.execPath,
      [distCli, 'run', '-c', contractPath, '--stage', 'prod'],
      {
        env: { ...process.env, MOCK_URL: mockServer.baseUrl },
        encoding: 'utf8',
      },
    );
    expect(stdout).toContain('Result: PASS (exit 0)');
  });
});
