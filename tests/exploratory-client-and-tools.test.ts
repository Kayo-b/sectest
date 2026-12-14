import fs from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createOpenAiLlmClient } from '../src/checks/exploratory/llm-client.js';
import { createExploratoryToolGateway } from '../src/checks/exploratory/tools.js';
import { exploratoryAgentCheck } from '../src/checks/exploratory/agent-check.js';
import type { ExploratoryTraceRecord, LlmClient } from '../src/checks/exploratory/types.js';
import { createDefaultRegistry } from '../src/index.js';
import { executeEngineRun } from '../src/engine/runner.js';
import type {
  CheckExecutionContext,
  ProbeClientInterface,
  ProbeExchange,
  ProbeRequest,
} from '../src/engine/types.js';
import type { TargetSurface } from '../src/surface/types.js';

const servers: http.Server[] = [];
const tempDirs: string[] = [];

async function startTempServer(
  handler: http.RequestListener,
): Promise<{ baseUrl: string; server: http.Server }> {
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { baseUrl: `http://127.0.0.1:${port}`, server };
}

afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop()!;
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    await fs.rm(d, { recursive: true, force: true });
  }
});

function makeSurface(): TargetSurface {
  return {
    targetName: 'sample-api',
    baseUrl: 'https://staging.example.com',
    openApiPath: '/tmp/openapi.yaml',
    openApiVersion: '3.0.3',
    securitySchemes: {},
    operations: [
      {
        method: 'GET',
        pathTemplate: '/v1/accounts/{accountId}/users',
        resolvedPath: '/v1/accounts/t1/users',
        operationId: 'listAccountUsers',
        parameters: [
          { name: 'accountId', in: 'path', required: true, schema: { type: 'string' } },
        ],
        effectiveSecurity: [[{ name: 'bearerAuth', kind: 'http-bearer', scheme: 'bearer' }]],
        effectiveAuth: {
          source: 'spec',
          schemes: [{ name: 'bearerAuth', kind: 'http-bearer', scheme: 'bearer' }],
        },
        isDeclaredPublic: false,
        tags: ['accounts'],
      },
    ],
  };
}

describe('createOpenAiLlmClient', () => {
  it('sends OpenAI /chat/completions request with Bearer key and parses tool_calls', async () => {
    let seenAuth: string | undefined;
    let seenBody: Record<string, unknown> | undefined;

    const { baseUrl } = await startTempServer(async (req, res) => {
      seenAuth = req.headers.authorization;
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      seenBody = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          choices: [
            {
              finish_reason: 'tool_calls',
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'call_abc',
                    type: 'function',
                    function: {
                      name: 'list_personas',
                      // Simulate Ollama returning an object instead of JSON string
                      arguments: {},
                    },
                  },
                ],
              },
            },
          ],
          usage: { prompt_tokens: 100, completion_tokens: 20, total_tokens: 120 },
        }),
      );
    });

    const client = createOpenAiLlmClient({
      baseUrl: `${baseUrl}/v1/`,
      model: 'qwen4:35b-a3b-nvfp4',
      apiKeyEnv: 'VPS_LLM_KEY',
      env: { VPS_LLM_KEY: 'super-secret-llm-key-999' },
    });

    const reply = await client.chat({
      messages: [{ role: 'user', content: 'hi' }],
      tools: [],
    });

    expect(seenAuth).toBe('Bearer super-secret-llm-key-999');
    expect(seenBody?.model).toBe('qwen4:35b-a3b-nvfp4');
    expect(seenBody?.stream).toBe(false);
    expect(reply.message.tool_calls).toEqual([
      {
        id: 'call_abc',
        type: 'function',
        function: { name: 'list_personas', arguments: '{}' },
      },
    ]);
    expect(reply.usage?.totalTokens).toBe(120);
  });

  it('fails fast with EXPLORATORY_LLM_ERROR when apiKeyEnv is unset or server errors (redacting key)', async () => {
    const missingKeyClient = createOpenAiLlmClient({
      baseUrl: 'http://127.0.0.1:11434/v1',
      model: 'qwen4:35b-a3b-nvfp4',
      apiKeyEnv: 'UNSET_LLM_KEY',
      env: {},
    });

    await expect(
      missingKeyClient.chat({ messages: [{ role: 'user', content: 'hi' }], tools: [] }),
    ).rejects.toMatchObject({
      code: 'EXPLORATORY_LLM_ERROR',
      exitCode: 2,
      message: expect.stringContaining('UNSET_LLM_KEY'),
    });

    const { baseUrl } = await startTempServer((_req, res) => {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('invalid api key super-secret-llm-key-999');
    });

    const failingClient = createOpenAiLlmClient({
      baseUrl: `${baseUrl}/v1`,
      model: 'qwen4:35b-a3b-nvfp4',
      apiKeyEnv: 'VPS_LLM_KEY',
      env: { VPS_LLM_KEY: 'super-secret-llm-key-999' },
    });

    try {
      await failingClient.chat({ messages: [{ role: 'user', content: 'hi' }], tools: [] });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toMatchObject({ code: 'EXPLORATORY_LLM_ERROR', exitCode: 2 });
      expect((err as Error).message).not.toContain('super-secret-llm-key-999');
      expect((err as Error).message).toContain('[REDACTED]');
    }
  });

  it('includes ollama serve hint when localhost:11434 is unreachable', async () => {
    const client = createOpenAiLlmClient({
      baseUrl: 'http://localhost:11434/v1',
      model: 'qwen4:35b-a3b-nvfp4',
      fetchImpl: async () => {
        throw new Error('connect ECONNREFUSED 127.0.0.1:11434');
      },
    });

    await expect(
      client.chat({ messages: [{ role: 'user', content: 'hi' }], tools: [] }),
    ).rejects.toMatchObject({
      code: 'EXPLORATORY_LLM_ERROR',
      exitCode: 2,
      message: expect.stringContaining('ollama serve'),
    });
  });
});

describe('createExploratoryToolGateway sandbox invariants', () => {
  it('blocks off-host SSRF paths, enforces maxRequests, keeps credentials blind, and rejects hallucinated exchangeIds', async () => {
    const sentRequests: ProbeRequest[] = [];
    const rawSecretToken = 'tok-tenant-b-ultra-secret-888';

    const probeClient: ProbeClientInterface = {
      stage: 'test',
      async send(req: ProbeRequest): Promise<ProbeExchange> {
        sentRequests.push(req);
        return {
          request: {
            method: req.method,
            url: `https://staging.example.com${req.path}`,
            headers: { Authorization: '[REDACTED]' },
          },
          response: {
            status: 200,
            statusText: 'OK',
            headers: { 'content-type': 'application/json' },
            bodyExcerpt: `{"users":[{"email":"alice@tenant-a.example"}],"echo":"${rawSecretToken}"}`,
          },
          rawBody: `{"users":[{"email":"alice@tenant-a.example"}],"echo":"${rawSecretToken}"}`,
          rawHeaders: { 'content-type': 'application/json' },
          durationMs: 12,
        };
      },
    };

    const ctx: CheckExecutionContext = {
      surface: makeSurface(),
      stage: 'test',
      operations: makeSurface().operations,
      probeClient,
      personasMeta: {
        tenantB_admin: { tenant: 'tenantB', role: 'admin' },
      },
      credentialResolver: {
        async resolve(name: string) {
          if (name === 'tenantB_admin') {
            return { headers: { Authorization: `Bearer ${rawSecretToken}` } };
          }
          throw new Error(`unknown ${name}`);
        },
      },
    };

    const gateway = createExploratoryToolGateway({ ctx, maxRequests: 2 });

    // 1. list_personas exposes metadata only (no env var names or tokens)
    const personasRes = JSON.stringify(await gateway.executeTool('list_personas', {}));
    expect(personasRes).toContain('tenantB_admin');
    expect(personasRes).toContain('tenantB');
    expect(personasRes).not.toContain(rawSecretToken);

    // 2. Off-host / SSRF paths rejected with ZERO network requests
    for (const badPath of [
      'http://169.254.169.254/latest/meta-data/',
      'https://evil.example/steal',
      '//evil.example/steal',
      '/\\evil.example/steal',
      'relative/no-slash',
    ]) {
      const res = (await gateway.executeTool('probe_endpoint', {
        method: 'GET',
        path: badPath,
      })) as { error?: string };
      expect(res.error).toContain('Sandbox rejected');
    }
    expect(sentRequests).toHaveLength(0);

    // 3. Valid persona probe injects auth without ever exposing raw token to model
    const probe1 = (await gateway.executeTool('probe_endpoint', {
      method: 'GET',
      path: '/v1/accounts/t1/users',
      persona: 'tenantB_admin',
    })) as Record<string, unknown>;
    expect(probe1.exchangeId).toBe('ex-1');
    expect(probe1.status).toBe(200);
    expect(sentRequests[0]?.headers?.Authorization).toBe(`Bearer ${rawSecretToken}`);
    expect(JSON.stringify(probe1)).not.toContain(rawSecretToken);

    // 4. Budget cap: 2nd probe succeeds, 3rd probe is blocked
    const probe2 = (await gateway.executeTool('probe_endpoint', {
      method: 'GET',
      path: '/v1/accounts/t1/users',
    })) as Record<string, unknown>;
    expect(probe2.exchangeId).toBe('ex-2');

    const probe3 = (await gateway.executeTool('probe_endpoint', {
      method: 'GET',
      path: '/v1/accounts/t1/users',
    })) as { error?: string };
    expect(probe3.error).toContain('Request budget exhausted');
    expect(sentRequests).toHaveLength(2);

    // 5. Hallucinated exchangeId rejected with zero findings added
    const fakeReport = (await gateway.executeTool('report_finding', {
      exchangeId: 'ex-999',
      ruleSuffix: 'fake-vuln',
      severity: 'critical',
      title: 'Invented issue',
      message: 'Did not actually happen',
      remediation: 'None',
    })) as { accepted: boolean; error?: string };
    expect(fakeReport.accepted).toBe(false);
    expect(fakeReport.error).toContain('Unknown exchangeId');
    expect(gateway.getFindings()).toHaveLength(0);
    expect(gateway.getRejectedFindingsCount()).toBe(1);

    // 6. Verified exchangeId accepted with redacted ledger evidence
    const validReport = (await gateway.executeTool('report_finding', {
      exchangeId: 'ex-1',
      ruleSuffix: 'bola-cross-tenant-read',
      severity: 'critical',
      title: 'Cross-tenant user list readable by Tenant B',
      message: 'tenantB_admin received 200 OK with Tenant A user emails',
      remediation: 'Enforce accountId tenant ownership check on listAccountUsers',
      targetTenant: 'tenantA',
    })) as { accepted: boolean; ruleId?: string };
    expect(validReport.accepted).toBe(true);
    expect(validReport.ruleId).toBe('exploratory.bola-cross-tenant-read');

    const findings = gateway.getFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]?.operation.path).toBe('/v1/accounts/{accountId}/users');
    expect(findings[0]?.evidence.details?.exchangeId).toBe('ex-1');
    expect(findings[0]?.evidence.details?.verifiedByLedger).toBe(true);
    expect(JSON.stringify(findings[0])).not.toContain(rawSecretToken);
  });
});

describe('exploratoryAgentCheck guardrails, maxSteps, and traceOut', () => {
  it('refuses --stage prod --layers exploratory with STAGE_CHECK_NOT_ALLOWED and zero LLM/HTTP calls', async () => {
    let llmCalls = 0;
    const mockLlm: LlmClient = {
      model: 'qwen4:35b-a3b-nvfp4',
      baseUrl: 'http://localhost:11434/v1',
      async chat() {
        llmCalls += 1;
        return { message: { role: 'assistant', content: 'done' } };
      },
    };

    const registry = createDefaultRegistry();
    await expect(
      executeEngineRun({
        surface: makeSurface(),
        stage: 'prod',
        registry,
        requestedLayers: ['exploratory'],
        exploratory: {
          baseUrl: 'http://localhost:11434/v1',
          model: 'qwen4:35b-a3b-nvfp4',
          maxSteps: 5,
          maxRequests: 5,
          timeoutMs: 10_000,
          temperature: 0.2,
          focus: ['bola-idor'],
        },
        llmClient: mockLlm,
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });
    expect(llmCalls).toBe(0);
  });

  it('enforces maxSteps cap and writes redacted JSONL traceOut', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-trace-'));
    tempDirs.push(dir);
    const traceOut = path.join(dir, 'nested', 'traces.jsonl');

    let stepCalls = 0;
    const runawayLlm: LlmClient = {
      model: 'qwen4:35b-a3b-nvfp4',
      baseUrl: 'http://localhost:11434/v1',
      async chat() {
        stepCalls += 1;
        return {
          message: {
            role: 'assistant',
            content: 'Leaking key raw-llm-key-abc123',
            tool_calls: [
              {
                id: `call_${stepCalls}`,
                type: 'function',
                function: { name: 'list_personas', arguments: '{}' },
              },
            ],
          },
        };
      },
    };

    const findings = await exploratoryAgentCheck.run({
      surface: makeSurface(),
      stage: 'test',
      operations: makeSurface().operations,
      probeClient: {
        stage: 'test',
        async send() {
          throw new Error('should not be called');
        },
      },
      exploratory: {
        baseUrl: 'http://localhost:11434/v1',
        model: 'qwen4:35b-a3b-nvfp4',
        apiKeyEnv: 'LLM_KEY',
        maxSteps: 3,
        maxRequests: 5,
        timeoutMs: 10_000,
        temperature: 0.2,
        focus: ['bola-idor'],
      },
      env: { LLM_KEY: 'raw-llm-key-abc123' },
      exploratoryTraceOut: traceOut,
      llmClient: runawayLlm,
    });

    expect(findings).toEqual([]);
    expect(stepCalls).toBe(3);

    const rawTrace = await fs.readFile(traceOut, 'utf8');
    expect(rawTrace).not.toContain('raw-llm-key-abc123');
    const lines = rawTrace.trim().split('\n');
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!) as ExploratoryTraceRecord;
    expect(parsed.model).toBe('qwen4:35b-a3b-nvfp4');
    expect(parsed.stepsUsed).toBe(3);
    expect(parsed.requestsUsed).toBe(0);
    expect(parsed.toolEvents).toHaveLength(3);
  });
});
