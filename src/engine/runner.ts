import { READ_ONLY_METHODS, type SurfaceOperation, type TargetSurface } from '../surface/types.js';
import type {
  AuthzConfig,
  BrowserConfig,
  ExploratoryConfig,
  HarConfig,
  InputConfig,
  ZapConfig,
} from '../config/schema.js';
import type { ZapExecutor } from '../checks/external/zap-types.js';
import type { BrowserDriver } from '../checks/browser/types.js';
import type { LlmClient } from '../checks/exploratory/types.js';
import type { HarTrafficSummary } from '../har/types.js';
import { validateAuthzRulesAgainstSurface } from '../checks/authz/match.js';
import { ProbeClient } from '../http/probe-client.js';
import {
  SectestError,
  type ActiveCheck,
  type CredentialResolverInterface,
  type Layer,
  type OperationExecutionRecord,
  type PassiveInspector,
  type PersonaMeta,
  type RawFinding,
  type Stage,
} from './types.js';
import type { PluginRegistry } from './registry.js';

export interface EngineRunOptions {
  surface: TargetSurface;
  stage: Stage;
  registry: PluginRegistry;
  /** Explicit layers requested by user (undefined = all stage-compatible registered layers). */
  requestedLayers?: Layer[];
  authz?: AuthzConfig;
  input?: InputConfig;
  zap?: ZapConfig;
  zapExecutor?: ZapExecutor;
  browser?: BrowserConfig;
  browserDriver?: BrowserDriver;
  har?: HarConfig;
  harTraffic?: HarTrafficSummary;
  exploratory?: ExploratoryConfig;
  exploratoryTraceOut?: string;
  llmClient?: LlmClient;
  personasMeta?: Record<string, PersonaMeta>;
  env?: Record<string, string | undefined>;
  credentialResolver?: CredentialResolverInterface;
  pathParams?: Record<string, string>;
  timeoutMs?: number;
  concurrency?: number;
  delayMs?: number;
  toolVersion?: string;
}

export interface EngineRunResult {
  rawFindings: RawFinding[];
  operations: OperationExecutionRecord[];
  startedAt: string;
  finishedAt: string;
  durationMs: number;
}

function deduplicateFindings(findings: RawFinding[]): RawFinding[] {
  const seen = new Set<string>();
  const unique: RawFinding[] = [];
  for (const f of findings) {
    const key = `${f.ruleId}|${f.operation.method}|${f.operation.path}|${f.subjectKey ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(f);
    }
  }
  return unique;
}

export async function executeEngineRun(
  options: EngineRunOptions,
): Promise<EngineRunResult> {
  const { surface, stage, registry, requestedLayers } = options;
  const availableLayers = registry.getAvailableLayers();

  if (requestedLayers && requestedLayers.length > 0) {
    for (const layer of requestedLayers) {
      if (!availableLayers.has(layer)) {
        const list = Array.from(availableLayers).join(', ');
        throw new SectestError(
          `Unknown or unregistered layer "${layer}". Available layers: ${list}`,
          'UNKNOWN_LAYER',
          2,
        );
      }
    }
  }

  const allChecks = registry.getActiveChecks();
  let selectedChecks: ActiveCheck[];

  if (requestedLayers && requestedLayers.length > 0) {
    const requestedSet = new Set(requestedLayers);
    const matchingChecks = allChecks.filter((c) => requestedSet.has(c.layer));

    if (stage === 'prod') {
      for (const layer of requestedSet) {
        const layerChecks = matchingChecks.filter((c) => c.layer === layer);
        if (layerChecks.length > 0 && layerChecks.every((c) => !c.prodSafe)) {
          const names = layerChecks.map((c) => `${c.id} (${c.layer})`).join(', ');
          throw new SectestError(
            `Stage guardrail refused non-prod-safe check(s) in prod stage: ${names}. Use --stage test for test-only layers.`,
            'STAGE_CHECK_NOT_ALLOWED',
            2,
          );
        }
      }
      selectedChecks = matchingChecks.filter((c) => c.prodSafe);
    } else {
      selectedChecks = matchingChecks;
    }
  } else {
    selectedChecks =
      stage === 'prod' ? allChecks.filter((c) => c.prodSafe) : allChecks;
  }

  if (
    stage === 'test' &&
    requestedLayers?.includes('authz') &&
    (!options.authz || options.authz.rules.length === 0)
  ) {
    throw new SectestError(
      'Layer "authz" was explicitly requested, but sectest.yaml defines no authz.rules',
      'CONFIG_INVALID',
      2,
    );
  }

  if (options.authz && options.authz.rules.length > 0) {
    validateAuthzRulesAgainstSurface(options.authz, surface);
  }

  const includeHygiene =
    !requestedLayers ||
    requestedLayers.length === 0 ||
    requestedLayers.includes('hygiene');
  const passiveInspectors: PassiveInspector[] = includeHygiene
    ? registry.getPassiveInspectors()
    : [];

  const runnableOperations: SurfaceOperation[] = [];
  const operationRecords: OperationExecutionRecord[] = [];

  for (const op of surface.operations) {
    if (stage === 'prod' && !READ_ONLY_METHODS.has(op.method)) {
      operationRecords.push({
        method: op.method,
        path: op.pathTemplate,
        operationId: op.operationId,
        skipped: true,
        skipReason: 'Skipped non-read-only HTTP method in prod stage',
        findingCount: 0,
      });
      continue;
    }

    runnableOperations.push(op);
    operationRecords.push({
      method: op.method,
      path: op.pathTemplate,
      operationId: op.operationId,
      skipped: false,
      findingCount: 0,
    });
  }

  const passiveFindings: RawFinding[] = [];
  const probeClient = new ProbeClient({
    baseUrl: surface.baseUrl,
    stage,
    timeoutMs: options.timeoutMs,
    concurrency: options.concurrency,
    delayMs: options.delayMs,
    toolVersion: options.toolVersion,
    passiveInspectors,
    onPassiveFindings: (items) => passiveFindings.push(...items),
  });

  const startedDate = new Date();
  const startedPerf = performance.now();
  const activeFindings: RawFinding[] = [];

  for (const check of selectedChecks) {
    const checkFindings = await check.run({
      surface,
      stage,
      operations: runnableOperations,
      probeClient,
      authz: options.authz,
      input: options.input,
      zap: options.zap,
      zapExecutor: options.zapExecutor,
      browser: options.browser,
      browserDriver: options.browserDriver,
      har: options.har,
      harTraffic: options.harTraffic,
      exploratory: options.exploratory,
      exploratoryTraceOut: options.exploratoryTraceOut,
      llmClient: options.llmClient,
      personasMeta: options.personasMeta,
      env: options.env,
      passiveInspectors: registry.getPassiveInspectors(),
      explicitLayers: options.requestedLayers,
      credentialResolver: options.credentialResolver,
      pathParams: options.pathParams,
    });
    activeFindings.push(...checkFindings);
  }

  const finishedDate = new Date();
  const durationMs = Math.round(performance.now() - startedPerf);
  const combined = deduplicateFindings([...activeFindings, ...passiveFindings]);

  const countByOp = new Map<string, number>();
  for (const f of combined) {
    const key = `${f.operation.method}|${f.operation.path}`;
    countByOp.set(key, (countByOp.get(key) ?? 0) + 1);
  }
  for (const rec of operationRecords) {
    rec.findingCount = countByOp.get(`${rec.method}|${rec.path}`) ?? 0;
  }

  return {
    rawFindings: combined,
    operations: operationRecords,
    startedAt: startedDate.toISOString(),
    finishedAt: finishedDate.toISOString(),
    durationMs,
  };
}
