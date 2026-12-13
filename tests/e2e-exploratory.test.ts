import fs from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import type { ExploratoryTraceRecord } from '../src/checks/exploratory/types.js';
import type { RunReport } from '../src/engine/types.js';
import { startMockApiServer, type MockApiServerHandle } from './fixtures/mock-api-server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sampleOpenApiPath = path.resolve(__dirname, 'fixtures/sample-openapi.yaml');

interface MockOpenAiHandle {
  baseUrl: string;
  callCount: number;
  reset(): void;
  close(): Promise<void>;
}

async function startMockOpenAiServer(expectedApiKey: string): Promise<MockOpenAiHandle> {
  let callCount = 0;

  const server = http.createServer(async (req, res) => {
    if (req.url !== '/v1/chat/completions' || req.method !== 'POST') {
      res.writeHead(404);
      res.end('not found');
      return;
    }

    if (req.headers.authorization !== `Bearer ${expectedApiKey}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'unauthorized' }));
      return;
    }

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const payload = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
      messages: Array<{ role: string; name?: string; content: string | null }>;
    };

    callCount += 1;
    const assistantTurns = payload.messages.filter((m) => m.role === 'assistant').length;

    let responseBody: Record<string, unknown>;
    if (assistantTurns === 0) {
      responseBody = {
        choices: [
          {
            finish_reason: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                {
                  id: 'call_1',
                  type: 'function',
                  function: { name: 'list_surface_operations', arguments: '{}' },
                },
                {
                  id: 'call_2',
                  type: 'function',
                  function: { name: 'list_personas', arguments: '{}' },
                },
                {
                  id: 'call_3',
                  type: 'function',
                  function: { name: 'inspect_har_samples', arguments: '{}' },
                },
              ],
            },
          },
        ],
      };
    } else if (assistantTurns === 1) {
      // Extract concrete path observed in HAR samples
      const harToolMsg = payload.messages.find(
        (m) => m.role === 'tool' && m.name === 'inspect_har_samples',
      );
      const harParsed = harToolMsg?.content
        ? (JSON.parse(harToolMsg.content) as { samples?: Array<{ path: string }> })
        : {};
      const discoveredPath =
        harParsed.samples?.[0]?.path ?? '/v1/accounts/11111111-1111-4111-8111-111111111111/users';

      responseBody = {
        choices: [
          {
            finish_reason: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                {
                  id: 'call_4',
                  type: 'function',
                  function: {
                    name: 'probe_endpoint',
                    arguments: JSON.stringify({
                      method: 'GET',
                      path: 'http://169.254.169.254/latest/meta-data/',
                    }),
                  },
                },
                {
                  id: 'call_5',
                  type: 'function',
                  function: {
                    name: 'probe_endpoint',
                    arguments: JSON.stringify({
                      method: 'GET',
                      path: discoveredPath,
                      persona: 'tenantB_admin',
                    }),
                  },
                },
              ],
            },
          },
        ],
      };
    } else if (assistantTurns === 2) {
      responseBody = {
        choices: [
          {
            finish_reason: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                {
                  id: 'call_6',
                  type: 'function',
                  function: {
                    name: 'report_finding',
                    arguments: JSON.stringify({
                      exchangeId: 'ex-999',
                      ruleSuffix: 'hallucinated-rce',
                      severity: 'critical',
                      title: 'Invented finding',
                      message: 'Should be rejected because ex-999 does not exist',
                      remediation: 'None',
                    }),
                  },
                },
                {
                  id: 'call_7',
                  type: 'function',
                  function: {
                    name: 'report_finding',
                    arguments: JSON.stringify({
                      exchangeId: 'ex-1',
                      ruleSuffix: 'bola-cross-tenant-read',
                      severity: 'critical',
                      title: 'Cross-tenant user list readable by Tenant B',
                      message:
                        'Probing the HAR-discovered Tenant A users route as tenantB_admin returned HTTP 200 with Tenant A user records.',
                      remediation:
                        'Verify that the authenticated principal belongs to the requested accountId tenant before returning users.',
                      targetTenant: 'tenantA',
                    }),
                  },
                },
              ],
            },
          },
        ],
      };
    } else {
      responseBody = {
        choices: [
          {
            finish_reason: 'stop',
            message: {
              role: 'assistant',
              content: 'Exploratory verification complete. Reported 1 verified BOLA finding.',
            },
          },
        ],
      };
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(responseBody));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    get callCount() {
      return callCount;
    },
    reset() {
      callCount = 0;
    },
    close() {
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe('E2E Exploratory LLM Agent (OpenAI-compatible server + HAR + mock API)', () => {
  const LLM_API_KEY = 'live-mock-llm-api-key-7777';
  let mockApi: MockApiServerHandle;
  let mockOpenAi: MockOpenAiHandle;
  let tempDir: string;
  let harPath: string;
  let contractPath: string;

  beforeAll(async () => {
    mockApi = await startMockApiServer('vulnerable');
    mockOpenAi = await startMockOpenAiServer(LLM_API_KEY);
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-exp-'));
    harPath = path.join(tempDir, 'qa.har');
    contractPath = path.join(tempDir, 'sectest.yaml');

    const harDoc = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: `${mockApi.baseUrl}/v1/accounts/11111111-1111-4111-8111-111111111111/users`,
              headers: [
                { name: 'Authorization', value: 'Bearer raw-har-qa-token-555' },
                { name: 'Cookie', value: 'sid=raw-har-cookie-666' },
              ],
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              content: { text: '{"users":[{"id":"u1","email":"alice@tenant-a.example"}]}' },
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
  name: b2b-exploratory-target
  openapi: ${sampleOpenApiPath}
  baseUrl: \${MOCK_URL}
personas:
  tenantB_admin:
    type: oauth2-client-credentials
    tokenUrl: \${MOCK_URL}/oauth/token
    clientIdEnv: OAUTH_CLIENT_ID
    clientSecretEnv: OAUTH_CLIENT_SECRET
    tenant: tenantB
    role: admin
exploratory:
  baseUrl: \${LLM_BASE_URL}
  model: qwen4:35b-a3b-nvfp4
  apiKeyEnv: LLM_API_KEY
  maxSteps: 10
  maxRequests: 10
  focus:
    - bola-idor
    - bfla-privilege-escalation
`,
      'utf8',
    );
  });

  afterAll(async () => {
    await mockOpenAi.close();
    await mockApi.close();
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('refuses --stage prod --layers exploratory with exit code 2 and zero LLM or target API calls', async () => {
    mockApi.resetRequests();
    mockOpenAi.reset();
    const errs: string[] = [];

    const code = await runCli(
      ['run', '-c', contractPath, '--stage', 'prod', '--layers', 'exploratory'],
      {
        stdout: () => {},
        stderr: (t) => errs.push(t),
        env: {
          MOCK_URL: mockApi.baseUrl,
          LLM_BASE_URL: mockOpenAi.baseUrl,
          LLM_API_KEY,
        },
      },
    );

    expect(code).toBe(2);
    expect(errs.join('\n')).toContain('STAGE_CHECK_NOT_ALLOWED');
    expect(mockOpenAi.callCount).toBe(0);
    expect(mockApi.requests).toEqual([]);
  });

  it('discovers HAR route, rejects SSRF and hallucinated ex-999, reports verified finding across all formats, and writes redacted traces.jsonl', async () => {
    mockApi.setMode('vulnerable');
    mockApi.resetRequests();
    mockOpenAi.reset();

    const env = {
      MOCK_URL: mockApi.baseUrl,
      LLM_BASE_URL: mockOpenAi.baseUrl,
      LLM_API_KEY,
      OAUTH_CLIENT_ID: 'tenant-b-client',
      OAUTH_CLIENT_SECRET: 'tenant-b-secret-xyz',
    };

    const tracePath = path.join(tempDir, 'traces.jsonl');
    const jsonOut = path.join(tempDir, 'report.json');
    const junitOut = path.join(tempDir, 'report.xml');
    const sarifOut = path.join(tempDir, 'report.sarif');
    const cliOut: string[] = [];

    expect(
      await runCli(
        [
          'run',
          '-c',
          contractPath,
          '--stage',
          'test',
          '--layers',
          'exploratory',
          '--har',
          harPath,
          '--trace-out',
          tracePath,
          '--format',
          'cli',
        ],
        { stdout: (t) => cliOut.push(t), stderr: () => {}, env },
      ),
    ).toBe(1);

    expect(
      await runCli(
        [
          'run',
          '-c',
          contractPath,
          '--stage',
          'test',
          '--layers',
          'exploratory',
          '--har',
          harPath,
          '--format',
          'json',
          '-o',
          jsonOut,
        ],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    expect(
      await runCli(
        [
          'run',
          '-c',
          contractPath,
          '--stage',
          'test',
          '--layers',
          'exploratory',
          '--har',
          harPath,
          '--format',
          'junit',
          '-o',
          junitOut,
        ],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    expect(
      await runCli(
        [
          'run',
          '-c',
          contractPath,
          '--stage',
          'test',
          '--layers',
          'exploratory',
          '--har',
          harPath,
          '--format',
          'sarif',
          '-o',
          sarifOut,
        ],
        { stdout: () => {}, stderr: () => {}, env },
      ),
    ).toBe(1);

    const [jsonText, junitText, sarifText, traceText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
      fs.readFile(tracePath, 'utf8'),
    ]);

    const cliText = cliOut.join('\n');
    const report = JSON.parse(jsonText) as RunReport;
    const ruleIds = report.findings.map((f) => f.ruleId);

    // Verified finding present; hallucinated ex-999 finding absent
    expect(ruleIds).toContain('exploratory.bola-cross-tenant-read');
    expect(ruleIds).not.toContain('exploratory.hallucinated-rce');
    expect(cliText).toContain('exploratory.bola-cross-tenant-read');
    expect(junitText).toContain('exploratory.bola-cross-tenant-read');
    expect(sarifText).toContain('exploratory.bola-cross-tenant-read');

    // Trace JSONL verified
    const traceLines = traceText.trim().split('\n');
    expect(traceLines).toHaveLength(1);
    const trace = JSON.parse(traceLines[0]!) as ExploratoryTraceRecord;
    expect(trace.model).toBe('qwen4:35b-a3b-nvfp4');
    expect(trace.stepsUsed).toBe(4);
    expect(trace.requestsUsed).toBe(1);
    expect(trace.verifiedFindingRuleIds).toEqual(['exploratory.bola-cross-tenant-read']);
    expect(trace.rejectedFindingsCount).toBe(1);

    // Zero raw secrets across ALL artifacts and traces
    const secrets = [
      LLM_API_KEY,
      'raw-har-qa-token-555',
      'raw-har-cookie-666',
      'tenant-b-secret-xyz',
      'tok-tenant-b-admin-oauth',
    ];
    for (const artifact of [cliText, jsonText, junitText, sarifText, traceText]) {
      for (const secret of secrets) {
        expect(artifact).not.toContain(secret);
      }
    }
  });
});
