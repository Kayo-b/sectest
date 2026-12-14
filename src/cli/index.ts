#!/usr/bin/env node
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Command, CommanderError } from 'commander';
import {
  createDefaultRegistry,
  discoverTargetSurface,
  loadDomainContract,
  runSectest,
  SectestError,
  TOOL_VERSION,
  validateAuthzRulesAgainstSurface,
  type BrowserDriver,
  type ExitCode,
  type Layer,
  type LlmClient,
  type Severity,
  type Stage,
  type ZapExecutor,
} from '../index.js';
import { scaffoldContractFiles } from './init.js';

const VALID_STAGES = new Set<Stage>(['prod', 'test']);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
  env?: Record<string, string | undefined>;
  now?: Date;
  zapExecutor?: ZapExecutor;
  browserDriver?: BrowserDriver;
  llmClient?: LlmClient;
}

function parseStage(value: string): Stage {
  if (!VALID_STAGES.has(value as Stage)) {
    throw new SectestError(
      `Invalid --stage "${value}". Expected "prod" or "test".`,
      'CLI_INVALID_OPTION',
      2,
    );
  }
  return value as Stage;
}

function parseSeverity(value: string): Severity {
  if (!VALID_SEVERITIES.has(value as Severity)) {
    throw new SectestError(
      `Invalid --fail-on "${value}". Expected one of: critical, high, medium, low, info.`,
      'CLI_INVALID_OPTION',
      2,
    );
  }
  return value as Severity;
}

function parseLayers(value: string): Layer[] {
  return value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean) as Layer[];
}

function parsePositiveInt(value: string, flag: string, allowZero = false): number {
  const num = Number(value);
  if (!Number.isInteger(num) || (allowZero ? num < 0 : num <= 0)) {
    throw new SectestError(
      `Invalid ${flag} "${value}". Expected ${allowZero ? 'a non-negative' : 'a positive'} integer.`,
      'CLI_INVALID_OPTION',
      2,
    );
  }
  return num;
}

export async function runCli(
  argv: string[],
  io: CliIo = {
    stdout: (text) => process.stdout.write(`${text}\n`),
    stderr: (text) => process.stderr.write(`${text}\n`),
    env: process.env,
  },
): Promise<ExitCode> {
  let exitCode: ExitCode = 0;

  const program = new Command();
  program
    .name('sectest')
    .description(
      'CI-native web, application, and API security testing harness for QA pipelines',
    )
    .version(TOOL_VERSION)
    .exitOverride()
    .configureOutput({
      writeOut: (str) => io.stdout(str.trimEnd()),
      writeErr: (str) => io.stderr(str.trimEnd()),
    });

  program
    .command('run')
    .description('Run security boundary and hygiene checks against a target API')
    .requiredOption('-c, --config <file>', 'Path to domain security contract (sectest.yaml)')
    .option('--stage <stage>', 'Execution stage: prod (read-only lock) or test')
    .option('--layers <layers>', 'Comma-separated check layers to run (e.g. auth,hygiene)')
    .option('--fail-on <severity>', 'Fail threshold: critical, high, medium, low, info')
    .option('--format <format>', 'Output format: cli, json, junit, sarif', 'cli')
    .option('-o, --output <path>', 'Write report to a file instead of stdout')
    .option('--base-url <url>', 'Override target.baseUrl from contract')
    .option('--har <file>', 'Path to Playwright/browser HAR 1.2 traffic capture')
    .option('--trace-out <path>', 'Append redacted exploratory agent JSONL trajectory to this path')
    .option('--concurrency <n>', 'Max concurrent HTTP probes')
    .option('--timeout-ms <ms>', 'Per-request timeout in milliseconds')
    .option('--delay-ms <ms>', 'Optional delay between probes in milliseconds')
    .action(async (opts: {
      config: string;
      stage?: string;
      layers?: string;
      failOn?: string;
      format: string;
      output?: string;
      baseUrl?: string;
      har?: string;
      traceOut?: string;
      concurrency?: string;
      timeoutMs?: string;
      delayMs?: string;
    }) => {
      const registry = createDefaultRegistry();
      const reporter = registry.getReporter(opts.format);

      const report = await runSectest({
        configPath: opts.config,
        overrides: {
          stage: opts.stage ? parseStage(opts.stage) : undefined,
          failOn: opts.failOn ? parseSeverity(opts.failOn) : undefined,
          baseUrl: opts.baseUrl,
          harFile: opts.har,
          traceOut: opts.traceOut,
          concurrency: opts.concurrency
            ? parsePositiveInt(opts.concurrency, '--concurrency')
            : undefined,
          timeoutMs: opts.timeoutMs
            ? parsePositiveInt(opts.timeoutMs, '--timeout-ms')
            : undefined,
          delayMs: opts.delayMs
            ? parsePositiveInt(opts.delayMs, '--delay-ms', true)
            : undefined,
        },
        layers: opts.layers ? parseLayers(opts.layers) : undefined,
        registry,
        zapExecutor: io.zapExecutor,
        browserDriver: io.browserDriver,
        llmClient: io.llmClient,
        env: io.env,
        now: io.now,
      });

      const rendered = reporter.render(report);
      if (opts.output) {
        const outPath = path.resolve(opts.output);
        await fs.mkdir(path.dirname(outPath), { recursive: true });
        await fs.writeFile(outPath, `${rendered}\n`, 'utf8');
      } else {
        io.stdout(rendered);
      }

      exitCode = report.summary.exitCode;
    });

  program
    .command('validate')
    .description('Validate sectest.yaml and OpenAPI specification without sending HTTP requests')
    .requiredOption('-c, --config <file>', 'Path to domain security contract (sectest.yaml)')
    .action(async (opts: { config: string }) => {
      const contract = await loadDomainContract(opts.config, {}, io.env);
      const surface = await discoverTargetSurface(contract);
      validateAuthzRulesAgainstSurface(contract.authz, surface);
      const publicCount = surface.operations.filter((o) => o.isDeclaredPublic).length;
      const undeclaredCount = surface.operations.filter(
        (o) => !o.isDeclaredPublic && o.effectiveAuth.schemes.length === 0,
      ).length;
      const authzRuleCount = contract.authz?.rules.length ?? 0;

      for (const warning of surface.warnings ?? []) {
        io.stdout(`Warning [${warning.code}]: ${warning.message}`);
      }

      io.stdout(
        `Valid contract "${surface.targetName}" (OpenAPI ${surface.openApiVersion}, stage=${contract.stage}, operations=${surface.operations.length}, declaredPublic=${publicCount}, undeclaredUnsecured=${undeclaredCount}, authzRules=${authzRuleCount})`,
      );
      exitCode = 0;
    });

  program
    .command('init')
    .description('Scaffold a commented sectest.yaml contract and .env.example in the current directory')
    .option('--force', 'Overwrite existing sectest.yaml and .env.example files', false)
    .action(async (opts: { force: boolean }) => {
      const result = await scaffoldContractFiles({
        cwd: io.cwd ?? process.cwd(),
        force: opts.force,
      });
      io.stdout(`Created scaffold files: ${result.createdFiles.map((f) => path.basename(f)).join(', ')}`);
      exitCode = 0;
    });

  try {
    await program.parseAsync(argv, { from: 'user' });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version') {
        return 0;
      }
      return 2;
    }
    if (err instanceof SectestError) {
      io.stderr(`Error [${err.code}]: ${err.message}`);
      return err.exitCode;
    }
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Unexpected error: ${message}`);
    return 2;
  }
}

function isCliEntrypoint(): boolean {
  if (!process.argv[1]) return false;
  try {
    return (
      fsSync.realpathSync(process.argv[1]) ===
      fsSync.realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  }
}

if (isCliEntrypoint()) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
