import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import {
  buildZapPlan,
  type ZapExecutionInput,
  type ZapExecutor,
} from '../src/checks/external/index.js';
import type { RunReport } from '../src/engine/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sampleOpenApiPath = path.resolve(__dirname, 'fixtures/sample-openapi.yaml');

describe('E2E headless OWASP ZAP adapter via CLI', () => {
  let tempDir: string;

  beforeAll(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-zap-'));
  });

  afterAll(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  function createMockZapExecutor(onExecute?: (input: ZapExecutionInput, planYaml: string) => void): ZapExecutor {
    return {
      async execute(input) {
        const planYaml = buildZapPlan({
          targetName: input.surface.targetName,
          targetUrl: input.surface.baseUrl,
          openApiRef: '/zap/wrk/openapi.yaml',
          isOpenApiUrl: false,
          reportDir: '/zap/wrk',
          reportFile: 'zap-report.json',
          config: input.config,
          hasAuthHeader: Boolean(input.authHeader),
        });
        onExecute?.(input, planYaml);

        return {
          planYaml,
          report: {
            '@version': '2.15.0',
            site: [
              {
                '@name': input.surface.baseUrl,
                alerts: [
                  {
                    pluginid: '40018',
                    name: 'SQL Injection',
                    riskcode: '3',
                    cweid: '89',
                    solution: '<p>Use parameterized queries.</p>',
                    instances: [
                      {
                        uri: `${input.surface.baseUrl}/v1/accounts/11111111-1111-4111-8111-111111111111/users?token=raw-query-secret`,
                        method: 'GET',
                        param: 'filter',
                        evidence: 'Bearer tok-zap-live-secret-1234',
                      },
                    ],
                  },
                  {
                    pluginid: '10038',
                    name: 'Content Security Policy (CSP) Header Not Set',
                    riskcode: '2',
                    cweid: '693',
                    solution: '<p>Configure a strict Content-Security-Policy header.</p>',
                    instances: [
                      {
                        uri: `${input.surface.baseUrl}/v1/search`,
                        method: 'GET',
                      },
                    ],
                  },
                  {
                    pluginid: '10027',
                    name: 'Information Disclosure - Suspicious Comments',
                    riskcode: '0',
                    instances: [
                      {
                        uri: `${input.surface.baseUrl}/health`,
                        method: 'GET',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        };
      },
    };
  }

  function buildContractYaml(extraBaseline = ''): string {
    return `
target:
  name: b2b-zap-target
  openapi: ${sampleOpenApiPath}
  baseUrl: https://staging.example.com
stage: test
personas:
  scanner:
    type: bearer-env
    env: ZAP_SCANNER_TOKEN
zap:
  mode: active
  runner: docker
  persona: scanner
  maxRuleDurationInMins: 2
  excludePluginIds: ["10027"]
${extraBaseline}
`;
  }

  it('normalizes ZAP alerts onto OpenAPI templates, fails CI on high finding, and leaks zero secrets across all 4 formats', async () => {
    const contractPath = path.join(tempDir, 'zap-vuln.yaml');
    await fs.writeFile(contractPath, buildContractYaml(), 'utf8');

    let capturedPlan = '';
    const mockExec = createMockZapExecutor((_input, planYaml) => {
      capturedPlan = planYaml;
    });

    const env = { ZAP_SCANNER_TOKEN: 'tok-zap-live-secret-1234' };
    const jsonOut = path.join(tempDir, 'zap.json');
    const junitOut = path.join(tempDir, 'zap.xml');
    const sarifOut = path.join(tempDir, 'zap.sarif');

    const cliLines: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'test', '--layers', 'external'], {
        stdout: (t) => cliLines.push(t),
        stderr: () => {},
        env,
        zapExecutor: mockExec,
      }),
    ).toBe(1);

    for (const [fmt, out] of [
      ['json', jsonOut],
      ['junit', junitOut],
      ['sarif', sarifOut],
    ] as const) {
      expect(
        await runCli(
          ['run', '-c', contractPath, '--stage', 'test', '--layers', 'external', '--format', fmt, '-o', out],
          { stdout: () => {}, stderr: () => {}, env, zapExecutor: mockExec },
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
    // Plugin 10027 excluded -> only 40018 (high) and 10038 (medium)
    expect(report.findings.map((f) => f.ruleId).sort()).toEqual(['zap.10038', 'zap.40018']);
    const sqli = report.findings.find((f) => f.ruleId === 'zap.40018')!;
    expect(sqli.severity).toBe('high');
    expect(sqli.operation).toEqual({
      method: 'GET',
      path: '/v1/accounts/{accountId}/users',
      operationId: 'listAccountUsers',
    });

    // Zero raw secrets in generated plan YAML or any of the 4 report formats
    for (const text of [capturedPlan, cliText, jsonText, junitText, sarifText]) {
      expect(text).not.toContain('tok-zap-live-secret-1234');
      expect(text).not.toContain('raw-query-secret');
    }

    const sarif = JSON.parse(sarifText) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.results).toHaveLength(2);
  });

  it('supports zap.<pluginid> expiring baseline suppression (exit 0) and rejects --stage prod --layers external (exit 2)', async () => {
    const baselinedPath = path.join(tempDir, 'zap-baselined.yaml');
    await fs.writeFile(
      baselinedPath,
      buildContractYaml(`
baseline:
  - ruleId: zap.40018
    operationId: listAccountUsers
    reason: "False positive verified in SEC-301"
    expires: "2027-06-01"
policy:
  failOn: high
`),
      'utf8',
    );

    let executorCalls = 0;
    const mockExec = createMockZapExecutor(() => {
      executorCalls += 1;
    });

    // Baselined high finding -> only medium zap.10038 remains -> exit 0!
    expect(
      await runCli(['run', '-c', baselinedPath, '--stage', 'test', '--layers', 'external'], {
        stdout: () => {},
        stderr: () => {},
        env: { ZAP_SCANNER_TOKEN: 'tok-zap-live-secret-1234' },
        now: new Date('2026-12-10T12:00:00Z'),
        zapExecutor: mockExec,
      }),
    ).toBe(0);
    expect(executorCalls).toBe(1);

    // Prod stage hard rejection: exit 2, zero executor calls!
    const stderr: string[] = [];
    expect(
      await runCli(['run', '-c', baselinedPath, '--stage', 'prod', '--layers', 'external'], {
        stdout: () => {},
        stderr: (t) => stderr.push(t),
        env: {},
        zapExecutor: mockExec,
      }),
    ).toBe(2);
    expect(stderr.join('\n')).toContain('STAGE_CHECK_NOT_ALLOWED');
    expect(executorCalls).toBe(1);
  });
});
