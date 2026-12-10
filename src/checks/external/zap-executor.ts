import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { SectestError } from '../../engine/types.js';
import { redactText } from '../../http/redactor.js';
import {
  buildZapPlan,
  ZAP_AUTH_HEADER_ENV,
  ZAP_AUTH_VALUE_ENV,
} from './zap-plan.js';
import type {
  ZapExecutionInput,
  ZapExecutionOutput,
  ZapExecutor,
  ZapJsonReport,
} from './zap-types.js';

export interface ZapCommandSpec {
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  planPath: string;
  reportPath: string;
  planYaml: string;
}

function rewriteLocalhostForDocker(baseUrl: string): { url: string; usedHostGateway: boolean } {
  try {
    const parsed = new URL(baseUrl);
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
      parsed.hostname = 'host.docker.internal';
      return { url: parsed.toString().replace(/\/+$/, ''), usedHostGateway: true };
    }
    return { url: baseUrl, usedHostGateway: false };
  } catch {
    return { url: baseUrl, usedHostGateway: false };
  }
}

export function buildZapCommand(
  input: ZapExecutionInput,
  workDir: string,
  copiedOpenApiFilename?: string,
): ZapCommandSpec {
  const { surface, config, authHeader } = input;
  const isHttpOpenApi =
    surface.openApiPath.startsWith('http://') || surface.openApiPath.startsWith('https://');
  const reportFile = 'zap-report.json';
  const planPath = path.join(workDir, 'zap-plan.yaml');
  const reportPath = path.join(workDir, reportFile);

  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  if (authHeader) {
    childEnv[ZAP_AUTH_HEADER_ENV] = authHeader.headerName;
    childEnv[ZAP_AUTH_VALUE_ENV] = authHeader.headerValue;
  }

  if (config.runner === 'docker') {
    const { url: dockerTargetUrl, usedHostGateway } = rewriteLocalhostForDocker(surface.baseUrl);
    const containerWorkDir = '/zap/wrk';
    const openApiRef = isHttpOpenApi
      ? surface.openApiPath
      : `${containerWorkDir}/${copiedOpenApiFilename ?? 'openapi.yaml'}`;

    const planYaml = buildZapPlan({
      targetName: surface.targetName,
      targetUrl: dockerTargetUrl,
      openApiRef,
      isOpenApiUrl: isHttpOpenApi,
      reportDir: containerWorkDir,
      reportFile,
      config,
      hasAuthHeader: Boolean(authHeader),
    });

    // Pass env var NAMES only (-e VAR), never "=secret", so tokens never appear in process argv.
    const args: string[] = [
      'run',
      '--rm',
      '-v',
      `${workDir}:${containerWorkDir}:rw`,
      '-t',
    ];
    if (usedHostGateway) {
      args.push('--add-host', 'host.docker.internal:host-gateway');
    }
    if (authHeader) {
      args.push('-e', ZAP_AUTH_HEADER_ENV, '-e', ZAP_AUTH_VALUE_ENV);
    }
    args.push(config.image, 'zap.sh', '-cmd', '-autorun', `${containerWorkDir}/zap-plan.yaml`);

    return {
      command: 'docker',
      args,
      env: childEnv,
      planPath,
      reportPath,
      planYaml,
    };
  }

  // Local zap.sh runner
  const openApiRef = isHttpOpenApi
    ? surface.openApiPath
    : path.join(workDir, copiedOpenApiFilename ?? 'openapi.yaml');

  const planYaml = buildZapPlan({
    targetName: surface.targetName,
    targetUrl: surface.baseUrl,
    openApiRef,
    isOpenApiUrl: isHttpOpenApi,
    reportDir: workDir,
    reportFile,
    config,
    hasAuthHeader: Boolean(authHeader),
  });

  return {
    command: config.binaryPath,
    args: ['-cmd', '-autorun', planPath],
    env: childEnv,
    planPath,
    reportPath,
    planYaml,
  };
}

function runSubprocess(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeoutMs: number,
  runnerKind: 'docker' | 'local',
): Promise<{ exitCode: number | null; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < 8192) {
        stderr += chunk.toString('utf8');
      }
    });

    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      if (err.code === 'ENOENT') {
        const hint =
          runnerKind === 'docker'
            ? 'Install Docker or set zap.runner: local with zap.binaryPath pointing to zap.sh.'
            : `Ensure "${command}" is installed on PATH or set zap.runner: docker.`;
        reject(
          new SectestError(
            `Headless ZAP runner "${command}" is unavailable (${err.code}). ${hint}`,
            'ZAP_RUNNER_UNAVAILABLE',
            2,
          ),
        );
        return;
      }
      reject(
        new SectestError(
          `Failed to start headless ZAP runner "${command}": ${redactText(err.message, 200)}`,
          'ZAP_EXECUTION_FAILED',
          2,
        ),
      );
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        reject(
          new SectestError(
            `Headless ZAP execution timed out after ${timeoutMs}ms`,
            'ZAP_EXECUTION_FAILED',
            2,
          ),
        );
        return;
      }
      resolve({ exitCode: code, stderr });
    });
  });
}

export function createDefaultZapExecutor(): ZapExecutor {
  return {
    async execute(input: ZapExecutionInput): Promise<ZapExecutionOutput> {
      const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-zap-'));
      try {
        const isHttpOpenApi =
          input.surface.openApiPath.startsWith('http://') ||
          input.surface.openApiPath.startsWith('https://');
        let copiedFilename: string | undefined;

        if (!isHttpOpenApi) {
          const ext = path.extname(input.surface.openApiPath) || '.yaml';
          copiedFilename = `openapi${ext}`;
          await fs.copyFile(input.surface.openApiPath, path.join(workDir, copiedFilename));
        }

        const spec = buildZapCommand(input, workDir, copiedFilename);
        await fs.writeFile(spec.planPath, spec.planYaml, 'utf8');

        const { exitCode, stderr } = await runSubprocess(
          spec.command,
          spec.args,
          spec.env,
          input.config.timeoutMs,
          input.config.runner,
        );

        let rawReport: string;
        try {
          rawReport = await fs.readFile(spec.reportPath, 'utf8');
        } catch {
          const safeErr = stderr ? redactText(stderr, 240) : `exit code ${String(exitCode)}`;
          throw new SectestError(
            `Headless ZAP finished (exit ${String(exitCode)}) without producing ${path.basename(spec.reportPath)}: ${safeErr}`,
            'ZAP_EXECUTION_FAILED',
            2,
          );
        }

        let parsed: ZapJsonReport;
        try {
          parsed = JSON.parse(rawReport) as ZapJsonReport;
        } catch {
          throw new SectestError(
            'Headless ZAP produced invalid JSON in zap-report.json',
            'ZAP_EXECUTION_FAILED',
            2,
          );
        }

        return {
          report: parsed,
          planYaml: spec.planYaml,
        };
      } finally {
        await fs.rm(workDir, { recursive: true, force: true });
      }
    },
  };
}
