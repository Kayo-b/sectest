import fs from 'node:fs/promises';
import path from 'node:path';
import YAML from 'yaml';
import { SectestError, type Severity, type Stage } from '../engine/types.js';
import { ContractSchema, type ResolvedDomainContract } from './schema.js';

const ENV_VAR_PATTERN = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

export interface ContractLoadOverrides {
  stage?: Stage;
  failOn?: Severity;
  baseUrl?: string;
  harFile?: string;
  traceOut?: string;
  timeoutMs?: number;
  concurrency?: number;
  delayMs?: number;
}

export function interpolateEnvValues(
  value: unknown,
  env: Record<string, string | undefined>,
  fieldPath = '',
  skipTopLevelKeys: ReadonlySet<string> = new Set(['personas']),
): unknown {
  if (typeof value === 'string') {
    return value.replace(ENV_VAR_PATTERN, (_match, varName: string) => {
      const resolved = env[varName];
      if (resolved === undefined || resolved === '') {
        const location = fieldPath ? ` at "${fieldPath}"` : '';
        throw new SectestError(
          `Missing required environment variable "${varName}" referenced${location}`,
          'CONFIG_ENV_MISSING',
          2,
        );
      }
      return resolved;
    });
  }

  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      interpolateEnvValues(item, env, `${fieldPath}[${idx}]`, skipTopLevelKeys),
    );
  }

  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (fieldPath === '' && skipTopLevelKeys.has(k)) {
        out[k] = v;
        continue;
      }
      const childPath = fieldPath ? `${fieldPath}.${k}` : k;
      out[k] = interpolateEnvValues(v, env, childPath, skipTopLevelKeys);
    }
    return out;
  }

  return value;
}

function resolveOpenApiLocation(openApiSpec: string, configDir: string): string {
  if (openApiSpec.startsWith('http://') || openApiSpec.startsWith('https://')) {
    return openApiSpec;
  }
  return path.isAbsolute(openApiSpec)
    ? openApiSpec
    : path.resolve(configDir, openApiSpec);
}

export async function loadDomainContract(
  configPath: string,
  overrides: ContractLoadOverrides = {},
  env: Record<string, string | undefined> = process.env,
): Promise<ResolvedDomainContract> {
  const absoluteConfigPath = path.resolve(configPath);
  let rawContent: string;
  try {
    rawContent = await fs.readFile(absoluteConfigPath, 'utf8');
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new SectestError(
      `Unable to read contract file "${absoluteConfigPath}": ${message}`,
      'CONFIG_READ_ERROR',
      2,
    );
  }

  let parsedYaml: unknown;
  try {
    parsedYaml = YAML.parse(rawContent);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new SectestError(
      `Invalid YAML in contract file "${absoluteConfigPath}": ${message}`,
      'CONFIG_PARSE_ERROR',
      2,
    );
  }

  if (!parsedYaml || typeof parsedYaml !== 'object') {
    throw new SectestError(
      `Contract file "${absoluteConfigPath}" must contain a YAML mapping`,
      'CONFIG_INVALID',
      2,
    );
  }

  const interpolated = interpolateEnvValues(parsedYaml, env);
  const result = ContractSchema.safeParse(interpolated);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => {
        const loc = issue.path.length > 0 ? issue.path.join('.') : '<root>';
        return `  - ${loc}: ${issue.message}`;
      })
      .join('\n');
    throw new SectestError(
      `Invalid contract in "${absoluteConfigPath}":\n${details}`,
      'CONFIG_INVALID',
      2,
    );
  }

  const data = result.data;
  const effectiveStage: Stage = overrides.stage ?? data.stage ?? 'prod';
  const effectiveBaseUrl = (overrides.baseUrl ?? data.target.baseUrl).replace(/\/+$/, '');
  const configDir = path.dirname(absoluteConfigPath);
  const rawHarFile = overrides.harFile ?? data.har?.file;
  const resolvedHarPath = rawHarFile
    ? path.isAbsolute(rawHarFile)
      ? rawHarFile
      : overrides.harFile
        ? path.resolve(rawHarFile)
        : path.resolve(configDir, rawHarFile)
    : undefined;

  const rawTraceOut = overrides.traceOut ?? data.exploratory?.traceOut;
  const resolvedTraceOutPath = rawTraceOut
    ? path.isAbsolute(rawTraceOut)
      ? rawTraceOut
      : overrides.traceOut
        ? path.resolve(rawTraceOut)
        : path.resolve(configDir, rawTraceOut)
    : undefined;

  return {
    ...data,
    target: {
      ...data.target,
      baseUrl: effectiveBaseUrl,
    },
    stage: effectiveStage,
    policy: {
      failOn: overrides.failOn ?? data.policy.failOn,
    },
    http: {
      timeoutMs: overrides.timeoutMs ?? data.http.timeoutMs,
      concurrency: overrides.concurrency ?? data.http.concurrency,
      delayMs: overrides.delayMs ?? data.http.delayMs,
    },
    configPath: absoluteConfigPath,
    resolvedOpenApiPath: resolveOpenApiLocation(data.target.openapi, configDir),
    resolvedHarPath,
    resolvedTraceOutPath,
  };
}
