import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import type { RunReport } from '../src/engine/types.js';
import { REDACTED } from '../src/http/redactor.js';
import { startMockApiServer, type MockApiServerHandle } from './fixtures/mock-api-server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const gatewayOpenApiPath = path.resolve(__dirname, 'fixtures/gateway-openapi.yaml');

describe('E2E declaredAuth gateway overrides (vulnerable, hardened, prod-stage, redaction)', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;
  let contractPath: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-decl-'));
    contractPath = path.join(tempDir, 'sectest.yaml');

    await fs.writeFile(
      contractPath,
      `
target:
  name: gateway-api
  openapi: ${gatewayOpenApiPath}
  baseUrl: \${MOCK_URL}
publicRoutes:
  - method: GET
    path: /health
    reason: Load balancer liveness probe
declaredAuth:
  - pathPrefix: /gateway
    scheme: api-key
    header: x-api-key
    reason: API gateway enforces x-api-key on all gateway routes
policy:
  failOn: high
`,
      'utf8',
    );
  });

  afterAll(async () => {
    await mockServer.close();
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('validates cleanly without HTTP traffic and rejects zero-match or conflicting entries', async () => {
    mockServer.resetRequests();
    const out: string[] = [];
    const code = await runCli(['validate', '-c', contractPath], {
      stdout: (t) => out.push(t),
      stderr: () => {},
      env: { MOCK_URL: mockServer.baseUrl },
    });

    expect(code).toBe(0);
    expect(mockServer.requests).toEqual([]);
    expect(out.join('\n')).toContain('undeclaredUnsecured=0');

    const zeroMatchPath = path.join(tempDir, 'zero-match.yaml');
    await fs.writeFile(
      zeroMatchPath,
      `
target:
  name: gateway-api
  openapi: ${gatewayOpenApiPath}
  baseUrl: \${MOCK_URL}
declaredAuth:
  - method: GET
    path: /gone
    scheme: api-key
    header: x-api-key
    reason: Removed endpoint
`,
      'utf8',
    );
    const errZero: string[] = [];
    expect(
      await runCli(['validate', '-c', zeroMatchPath], {
        stdout: () => {},
        stderr: (t) => errZero.push(t),
        env: { MOCK_URL: mockServer.baseUrl },
      }),
    ).toBe(2);
    expect(errZero.join('\n')).toContain('GET /gone');
    expect(mockServer.requests).toEqual([]);

    const conflictPath = path.join(tempDir, 'conflict.yaml');
    await fs.writeFile(
      conflictPath,
      `
target:
  name: gateway-api
  openapi: ${gatewayOpenApiPath}
  baseUrl: \${MOCK_URL}
publicRoutes:
  - method: GET
    path: /health
    reason: Liveness probe
declaredAuth:
  - operationId: getGatewayHealth
    scheme: api-key
    header: x-api-key
    reason: Conflicts with publicRoutes
`,
      'utf8',
    );
    const errConflict: string[] = [];
    expect(
      await runCli(['validate', '-c', conflictPath], {
        stdout: () => {},
        stderr: (t) => errConflict.push(t),
        env: { MOCK_URL: mockServer.baseUrl },
      }),
    ).toBe(2);
    expect(errConflict.join('\n')).toContain('operationId=getGatewayHealth');
    expect(errConflict.join('\n')).toContain('GET /health');
    expect(mockServer.requests).toEqual([]);

    // Redundant entry when OpenAPI already declares security: warning printed, exit 0
    const securedSpecPath = path.join(tempDir, 'secured-openapi.yaml');
    await fs.writeFile(
      securedSpecPath,
      `
openapi: 3.0.3
info:
  title: Secured API
  version: 1.0.0
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /v1/items:
    get:
      operationId: listItems
      security:
        - bearerAuth: []
      responses:
        '200':
          description: ok
`,
      'utf8',
    );
    const redundantContractPath = path.join(tempDir, 'redundant.yaml');
    await fs.writeFile(
      redundantContractPath,
      `
target:
  name: secured-api
  openapi: ${securedSpecPath}
  baseUrl: \${MOCK_URL}
declaredAuth:
  - operationId: listItems
    scheme: api-key
    header: x-api-key
    reason: Redundant override
`,
      'utf8',
    );
    const redundantOut: string[] = [];
    expect(
      await runCli(['validate', '-c', redundantContractPath], {
        stdout: (t) => redundantOut.push(t),
        stderr: () => {},
        env: { MOCK_URL: mockServer.baseUrl },
      }),
    ).toBe(0);
    expect(redundantOut.join('\n')).toContain('DECLARED_AUTH_REDUNDANT');
    expect(redundantOut.join('\n')).toContain('redundant');
    expect(mockServer.requests).toEqual([]);
  });

  it('detects vulnerable gateway routes in test stage with authSource contract and redacts probe values across all report formats', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const jsonOut = path.join(tempDir, 'vuln.json');
    const junitOut = path.join(tempDir, 'vuln.xml');
    const sarifOut = path.join(tempDir, 'vuln.sarif');
    const cliOut: string[] = [];
    const env = { MOCK_URL: mockServer.baseUrl };

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--format', 'cli'],
        { stdout: (t) => cliOut.push(t), stderr: () => {}, env },
      ),
    ).toBe(1);
    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--format', 'json', '-o', jsonOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);
    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--format', 'junit', '-o', junitOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);
    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'test', '--format', 'sarif', '-o', sarifOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    const [jsonText, junitText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);
    const cliText = cliOut.join('\n');

    const report = JSON.parse(jsonText) as RunReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    expect(ruleIds.has('auth.undeclared-public-route')).toBe(false);
    expect(ruleIds.has('auth.missing-credential')).toBe(true);
    expect(ruleIds.has('auth.empty-credential-accepted')).toBe(true);
    expect(ruleIds.has('auth.invalid-credential-accepted')).toBe(true);

    const missingGet = report.findings.find(
      (f) => f.ruleId === 'auth.missing-credential' && f.operation.method === 'GET' && f.operation.path === '/gateway/profiles',
    );
    expect(missingGet?.severity).toBe('critical');
    expect(missingGet?.authSource).toBe('contract');

    const missingPost = report.findings.find(
      (f) => f.ruleId === 'auth.missing-credential' && f.operation.method === 'POST' && f.operation.path === '/gateway/profiles',
    );
    expect(missingPost?.authSource).toBe('contract');

    const invalidKeyFinding = report.findings.find(
      (f) => f.ruleId === 'auth.invalid-credential-accepted' && f.operation.path === '/gateway/invalid-key',
    );
    expect(invalidKeyFinding?.authSource).toBe('contract');
    expect(invalidKeyFinding?.evidence.request?.headers['x-api-key']).toBe(REDACTED);

    expect(cliText).toContain('[authSource: contract]');
    expect(junitText).toContain('authSource: contract');
    expect(sarifText).toContain('"authSource": "contract"');

    // No raw probe value in any report format
    for (const rendered of [cliText, jsonText, junitText, sarifText]) {
      expect(rendered).not.toContain('sectest-invalid-key-00000000');
    }
  });

  it('enforces read-only method lock and redaction in prod stage', async () => {
    mockServer.setMode('vulnerable');
    mockServer.resetRequests();

    const jsonOut = path.join(tempDir, 'prod.json');
    const env = { MOCK_URL: mockServer.baseUrl };

    expect(
      await runCli(
        ['run', '-c', contractPath, '--stage', 'prod', '--format', 'json', '-o', jsonOut],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    // POST /gateway/profiles must never be probed in prod
    expect(mockServer.requests.some((r) => r.method === 'POST')).toBe(false);

    const jsonText = await fs.readFile(jsonOut, 'utf8');
    expect(jsonText).not.toContain('sectest-invalid-key-00000000');

    const report = JSON.parse(jsonText) as RunReport;
    const postOp = report.operations.find(
      (o) => o.method === 'POST' && o.path === '/gateway/profiles',
    );
    expect(postOp?.skipped).toBe(true);
    expect(
      report.findings.some(
        (f) => f.ruleId === 'auth.missing-credential' && f.operation.method === 'GET' && f.authSource === 'contract',
      ),
    ).toBe(true);
  });

  it('exits 0 with zero active findings against hardened gateway in both test and prod stages', async () => {
    mockServer.setMode('hardened');
    const env = { MOCK_URL: mockServer.baseUrl };

    for (const stage of ['test', 'prod'] as const) {
      mockServer.resetRequests();
      const out: string[] = [];
      const code = await runCli(
        ['run', '-c', contractPath, '--stage', stage, '--format', 'json'],
        { stdout: (t) => out.push(t), stderr: () => {}, env },
      );

      expect(code).toBe(0);
      const report = JSON.parse(out.join('\n')) as RunReport;
      expect(report.summary.activeFindings).toBe(0);
      expect(report.findings).toEqual([]);
      if (stage === 'prod') {
        expect(mockServer.requests.some((r) => r.method === 'POST')).toBe(false);
      }
    }
  });
});
