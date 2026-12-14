import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import { loadDomainContract } from '../src/config/loader.js';
import type { RunReport, Stage } from '../src/engine/types.js';
import { startMockApiServer, type MockApiServerHandle } from './fixtures/mock-api-server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const gatewayOpenApiPath = path.resolve(__dirname, 'fixtures/gateway-openapi.yaml');

interface SkillDryRunRequest {
  contractPath: string;
  requestedStage?: Stage;
  prodConfirmed?: boolean;
  env: Record<string, string | undefined>;
}

interface SkillDryRunResult {
  status: 'needs_confirmation' | 'missing_env' | 'completed' | 'error';
  stage: Stage;
  exitCode?: number;
  message: string;
  missingEnvVars?: string[];
  findingsBySeverity?: Record<string, string[]>;
}

function collectPersonaEnvVars(personas: Record<string, Record<string, unknown>>): string[] {
  const vars = new Set<string>();
  for (const p of Object.values(personas)) {
    for (const key of ['env', 'usernameEnv', 'passwordEnv', 'clientIdEnv', 'clientSecretEnv']) {
      if (typeof p[key] === 'string') {
        vars.add(p[key]);
      }
    }
    if (p.bodyEnv && typeof p.bodyEnv === 'object') {
      for (const v of Object.values(p.bodyEnv as Record<string, unknown>)) {
        if (typeof v === 'string') vars.add(v);
      }
    }
  }
  return Array.from(vars);
}

/**
 * Scripted dry-run driver implementing the exact sectest-run SKILL.md protocol:
 * - prints CLI version
 * - validates contract first
 * - defaults to --stage test
 * - stops for confirmation with read-only lock notice before --stage prod
 * - checks env var presence without reading or printing values
 */
async function executeSkillDryRun(req: SkillDryRunRequest): Promise<SkillDryRunResult> {
  const versionOut: string[] = [];
  await runCli(['--version'], {
    stdout: (t) => versionOut.push(t),
    stderr: () => {},
  });

  const validateErr: string[] = [];
  const validateCode = await runCli(['validate', '-c', req.contractPath], {
    stdout: () => {},
    stderr: (t) => validateErr.push(t),
    env: req.env,
  });
  if (validateCode !== 0) {
    return {
      status: 'error',
      stage: req.requestedStage ?? 'test',
      exitCode: validateCode,
      message: validateErr.join('\n'),
    };
  }

  const stage: Stage = req.requestedStage ?? 'test';
  if (stage === 'prod' && !req.prodConfirmed) {
    return {
      status: 'needs_confirmation',
      stage: 'prod',
      message:
        'Production run requested (--stage prod). Production mode enforces a read-only HTTP method lock (GET, HEAD, OPTIONS only), keeps TLS verification enabled, and refuses test-only layers. Confirm before running.',
    };
  }

  const contract = await loadDomainContract(req.contractPath, { stage }, req.env);
  if (stage === 'test') {
    const personaVars = collectPersonaEnvVars(
      contract.personas as Record<string, Record<string, unknown>>,
    );
    const missing = personaVars.filter((v) => !req.env[v] || req.env[v]?.trim() === '');
    if (missing.length > 0) {
      return {
        status: 'missing_env',
        stage,
        missingEnvVars: missing,
        message: `Missing required environment variable(s): ${missing.join(', ')}. No authenticated probes were sent.`,
      };
    }
  }

  const runOut: string[] = [];
  const exitCode = await runCli(
    ['run', '-c', req.contractPath, '--stage', stage, '--format', 'json'],
    {
      stdout: (t) => runOut.push(t),
      stderr: () => {},
      env: req.env,
    },
  );

  const report = JSON.parse(runOut.join('\n')) as RunReport;
  const grouped: Record<string, string[]> = {};
  for (const f of report.findings) {
    if (f.status !== 'active') continue;
    grouped[f.severity] = grouped[f.severity] ?? [];
    grouped[f.severity]!.push(f.ruleId);
  }

  return {
    status: 'completed',
    stage,
    exitCode,
    message: `sectest ${versionOut.join('').trim()} completed (${stage}) with exit ${exitCode}`,
    findingsBySeverity: grouped,
  };
}

describe('Claude plugin manifest and sectest-run skill dry run', () => {
  let mockServer: MockApiServerHandle;
  let tempDir: string;
  let contractPath: string;

  beforeAll(async () => {
    mockServer = await startMockApiServer('vulnerable');
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-plugin-'));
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
    reason: Liveness probe
declaredAuth:
  - pathPrefix: /gateway
    scheme: api-key
    header: x-api-key
    reason: Gateway enforces x-api-key
personas:
  client_a:
    type: api-key-env
    in: header
    name: x-api-key
    env: SECTEST_DRYRUN_API_KEY
`,
      'utf8',
    );
  });

  afterAll(async () => {
    await mockServer.close();
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('ships valid .claude-plugin/plugin.json and ASCII-only skills/sectest-run/SKILL.md with required guardrails', async () => {
    const manifestPath = path.join(repoRoot, '.claude-plugin/plugin.json');
    const skillPath = path.join(repoRoot, 'skills/sectest-run/SKILL.md');
    const pkg = JSON.parse(
      await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8'),
    ) as { version: string };

    const manifest = JSON.parse(await fs.readFile(manifestPath, 'utf8')) as {
      name: string;
      version: string;
      skills: string[];
      compatibility: { sectestCliRange: string };
    };
    expect(manifest.name).toBe('sectest');
    expect(manifest.version).toBe(pkg.version);
    expect(manifest.skills).toContain('./skills/sectest-run');
    expect(manifest.compatibility.sectestCliRange).toBeTruthy();

    const skillText = await fs.readFile(skillPath, 'utf8');
    // ASCII-only check
    expect(/^[\x00-\x7F]*$/.test(skillText)).toBe(true);
    expect(skillText).toContain('./node_modules/.bin/sectest');
    expect(skillText).toContain('${CLAUDE_PLUGIN_ROOT}');
    expect(skillText).toContain('npx sectest');
    expect(skillText).toContain('--version');
    expect(skillText).toContain('--stage test');
    expect(skillText).toContain('--stage prod');
    expect(skillText).toContain('read-only');
    expect(skillText).toContain('confirmation');
    expect(skillText).toContain('Never read, print, log, or request credential values');
  });

  it('stops for confirmation on --stage prod without sending HTTP requests, reports unset env vars without leaking values, and defaults to test stage', async () => {
    // 1. Prod requested without confirmation -> stops with read-only lock notice and zero HTTP requests
    mockServer.resetRequests();
    const prodBlocked = await executeSkillDryRun({
      contractPath,
      requestedStage: 'prod',
      prodConfirmed: false,
      env: { MOCK_URL: mockServer.baseUrl },
    });
    expect(prodBlocked.status).toBe('needs_confirmation');
    expect(prodBlocked.message).toContain('read-only');
    expect(prodBlocked.message).toContain('Confirm');
    expect(mockServer.requests).toEqual([]);

    // 2. Missing persona env var -> names variable only, zero HTTP requests, zero secret printed
    mockServer.resetRequests();
    const missingEnv = await executeSkillDryRun({
      contractPath,
      env: { MOCK_URL: mockServer.baseUrl },
    });
    expect(missingEnv.status).toBe('missing_env');
    expect(missingEnv.missingEnvVars).toEqual(['SECTEST_DRYRUN_API_KEY']);
    expect(mockServer.requests).toEqual([]);

    // 3. Default test-stage run with env var set -> validates, runs --stage test, groups findings by severity, never prints secret
    mockServer.resetRequests();
    const secretVal = 'super-secret-dryrun-key-9999';
    const testRun = await executeSkillDryRun({
      contractPath,
      env: {
        MOCK_URL: mockServer.baseUrl,
        SECTEST_DRYRUN_API_KEY: secretVal,
      },
    });
    expect(testRun.status).toBe('completed');
    expect(testRun.stage).toBe('test');
    expect(testRun.exitCode).toBe(1);
    expect(testRun.findingsBySeverity?.critical).toContain('auth.missing-credential');
    expect(JSON.stringify(testRun)).not.toContain(secretVal);
  });
});
