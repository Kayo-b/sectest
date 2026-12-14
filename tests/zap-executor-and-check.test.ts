import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { CredentialResolver } from '../src/auth/resolver.js';
import {
  buildZapCommand,
  createDefaultZapExecutor,
  ZAP_AUTH_HEADER_ENV,
  ZAP_AUTH_VALUE_ENV,
  zapHeadlessCheck,
  type ZapExecutionInput,
  type ZapExecutor,
} from '../src/checks/external/index.js';
import { createDefaultRegistry, executeEngineRun, PluginRegistry } from '../src/index.js';
import type { ZapConfig } from '../src/config/schema.js';
import type { TargetSurface } from '../src/surface/types.js';

const baseConfig: ZapConfig = {
  mode: 'passive',
  runner: 'docker',
  image: 'ghcr.io/zaproxy/zaproxy:stable',
  binaryPath: 'zap.sh',
  timeoutMs: 300_000,
  maxRuleDurationInMins: 2,
  excludePluginIds: [],
};

const sampleSurface: TargetSurface = {
  targetName: 'b2b-api',
  baseUrl: 'http://127.0.0.1:8080',
  openApiPath: '/tmp/openapi.yaml',
  openApiVersion: '3.0.3',
  securitySchemes: {},
  operations: [
    {
      method: 'GET',
      pathTemplate: '/v1/users',
      resolvedPath: '/v1/users',
      operationId: 'listUsers',
      effectiveSecurity: [],
      effectiveAuth: { source: 'spec', schemes: [] },
      isDeclaredPublic: false,
      parameters: [],
      tags: [],
    },
  ],
};

describe('ZAP executor command builder and active check', () => {
  it('passes Docker auth env vars by name only (never raw token in argv or plan YAML) and rewrites localhost', () => {
    const rawSecret = 'Bearer super-secret-zap-token-999';
    const spec = buildZapCommand(
      {
        surface: sampleSurface,
        config: baseConfig,
        authHeader: {
          headerName: 'Authorization',
          headerValue: rawSecret,
        },
      },
      '/tmp/sectest-zap-test',
      'openapi.yaml',
    );

    expect(spec.command).toBe('docker');
    expect(spec.args).toContain('--add-host');
    expect(spec.args).toContain('host.docker.internal:host-gateway');
    expect(spec.args).toContain(ZAP_AUTH_HEADER_ENV);
    expect(spec.args).toContain(ZAP_AUTH_VALUE_ENV);
    // Raw token MUST NOT appear in argv or plan YAML
    expect(spec.args.join(' ')).not.toContain(rawSecret);
    expect(spec.planYaml).not.toContain(rawSecret);
    expect(spec.planYaml).toContain('http://host.docker.internal:8080');
    // Token is passed strictly via process env
    expect(spec.env[ZAP_AUTH_HEADER_ENV]).toBe('Authorization');
    expect(spec.env[ZAP_AUTH_VALUE_ENV]).toBe(rawSecret);
  });

  it('fails with ZAP_RUNNER_UNAVAILABLE (exit 2) and cleans up temp workspace when local binary is missing', async () => {
    const tmpOasDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-zap-oas-'));
    const oasPath = path.join(tmpOasDir, 'openapi.yaml');
    await fs.writeFile(oasPath, 'openapi: 3.0.3\ninfo:\n  title: t\n  version: "1"\npaths: {}\n');

    const beforeTmpEntries = (await fs.readdir(os.tmpdir())).filter((n) =>
      n.startsWith('sectest-zap-'),
    );

    try {
      const executor = createDefaultZapExecutor();
      await expect(
        executor.execute({
          surface: { ...sampleSurface, openApiPath: oasPath },
          config: {
            ...baseConfig,
            runner: 'local',
            binaryPath: 'nonexistent-zap-binary-for-sectest-test',
          },
        }),
      ).rejects.toMatchObject({
        code: 'ZAP_RUNNER_UNAVAILABLE',
        exitCode: 2,
      });

      const afterTmpEntries = (await fs.readdir(os.tmpdir())).filter((n) =>
        n.startsWith('sectest-zap-'),
      );
      expect(afterTmpEntries).toEqual(beforeTmpEntries);
    } finally {
      await fs.rm(tmpOasDir, { recursive: true, force: true });
    }
  });

  it('hard-blocks external layer on prod, skips when unconfigured, and injects persona credentials in test stage', async () => {
    const capturedInputs: ZapExecutionInput[] = [];
    const mockExecutor: ZapExecutor = {
      async execute(input) {
        capturedInputs.push(input);
        return {
          planYaml: '',
          report: {
            site: [
              {
                '@name': input.surface.baseUrl,
                alerts: [
                  {
                    pluginid: '10021',
                    name: 'X-Content-Type-Options Header Missing',
                    riskcode: '1',
                    instances: [{ uri: `${input.surface.baseUrl}/v1/users`, method: 'GET' }],
                  },
                ],
              },
            ],
          },
        };
      },
    };

    // Prod hard block
    await expect(
      executeEngineRun({
        surface: sampleSurface,
        stage: 'prod',
        registry: createDefaultRegistry(),
        requestedLayers: ['external'],
        zap: baseConfig,
        zapExecutor: mockExecutor,
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });
    expect(capturedInputs).toEqual([]);

    // Opt-in: no zap config and no explicit external layer -> executor not called
    const externalOnlyReg = new PluginRegistry().registerCheck(zapHeadlessCheck);
    await executeEngineRun({
      surface: sampleSurface,
      stage: 'test',
      registry: externalOnlyReg,
      zapExecutor: mockExecutor,
    });
    expect(capturedInputs).toEqual([]);

    // Test stage with persona resolution
    const resolver = new CredentialResolver({
      personas: {
        scanner: {
          type: 'bearer-env',
          env: 'ZAP_TOK',
          headerName: 'Authorization',
          headerPrefix: 'Bearer ',
        },
      },
      env: { ZAP_TOK: 'resolved-zap-token' },
    });

    const result = await executeEngineRun({
      surface: sampleSurface,
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['external'],
      zap: { ...baseConfig, persona: 'scanner' },
      zapExecutor: mockExecutor,
      credentialResolver: resolver,
    });

    expect(capturedInputs).toHaveLength(1);
    expect(capturedInputs[0]?.authHeader).toEqual({
      headerName: 'Authorization',
      headerValue: 'Bearer resolved-zap-token',
    });
    expect(result.rawFindings).toHaveLength(1);
    expect(result.rawFindings[0]?.ruleId).toBe('zap.10021');
  });
});
