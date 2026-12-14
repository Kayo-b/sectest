import { loadDomainContract, type ContractLoadOverrides } from './config/loader.js';
import { discoverTargetSurface } from './surface/openapi.js';
import { CredentialResolver } from './auth/resolver.js';
import { BUILT_IN_AUTH_CHECKS } from './checks/auth/index.js';
import { BUILT_IN_AUTHZ_CHECKS, validateAuthzRulesAgainstSurface } from './checks/authz/index.js';
import { BUILT_IN_INPUT_CHECKS } from './checks/input/index.js';
import { BUILT_IN_EXTERNAL_CHECKS, type ZapExecutor } from './checks/external/index.js';
import { BUILT_IN_BROWSER_CHECKS, type BrowserDriver } from './checks/browser/index.js';
import { BUILT_IN_HAR_CHECKS } from './checks/har/index.js';
import { BUILT_IN_EXPLORATORY_CHECKS, type LlmClient } from './checks/exploratory/index.js';
import { BUILT_IN_PASSIVE_INSPECTORS } from './checks/hygiene/index.js';
import { loadHarTraffic } from './har/loader.js';
import { PluginRegistry } from './engine/registry.js';
import { executeEngineRun } from './engine/runner.js';
import { applyBaselines } from './policy/baseline.js';
import { evaluatePolicyGate } from './policy/gate.js';
import { BUILT_IN_REPORTERS } from './reporters/index.js';
import type { Layer, PersonaMeta, RunReport } from './engine/types.js';

import { TOOL_VERSION } from './version.js';

export { TOOL_VERSION };

export * from './surface/types.js';
export * from './engine/types.js';
export * from './config/schema.js';
export * from './auth/types.js';
export { loadDomainContract, type ContractLoadOverrides } from './config/loader.js';
export { discoverTargetSurface } from './surface/openapi.js';
export { CredentialResolver } from './auth/resolver.js';
export { PluginRegistry } from './engine/registry.js';
export { executeEngineRun } from './engine/runner.js';
export { ProbeClient } from './http/probe-client.js';
export { REDACTED, redactHeaders, redactText, redactUrl } from './http/redactor.js';
export { BUILT_IN_AUTH_CHECKS } from './checks/auth/index.js';
export { BUILT_IN_AUTHZ_CHECKS, validateAuthzRulesAgainstSurface } from './checks/authz/index.js';
export { BUILT_IN_INPUT_CHECKS } from './checks/input/index.js';
export * from './checks/external/index.js';
export * from './checks/browser/index.js';
export * from './checks/har/index.js';
export * from './checks/exploratory/index.js';
export * from './har/types.js';
export { loadHarTraffic } from './har/loader.js';
export { BUILT_IN_PASSIVE_INSPECTORS } from './checks/hygiene/index.js';
export { BUILT_IN_REPORTERS } from './reporters/index.js';
export { computeFingerprint } from './policy/fingerprint.js';
export { applyBaselines } from './policy/baseline.js';
export { evaluatePolicyGate, SEVERITY_RANK } from './policy/gate.js';

export function createDefaultRegistry(): PluginRegistry {
  const registry = new PluginRegistry();
  for (const check of BUILT_IN_AUTH_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_AUTHZ_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_INPUT_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_EXTERNAL_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_BROWSER_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_HAR_CHECKS) {
    registry.registerCheck(check);
  }
  for (const check of BUILT_IN_EXPLORATORY_CHECKS) {
    registry.registerCheck(check);
  }
  for (const inspector of BUILT_IN_PASSIVE_INSPECTORS) {
    registry.registerPassiveInspector(inspector);
  }
  for (const reporter of BUILT_IN_REPORTERS) {
    registry.registerReporter(reporter);
  }
  return registry;
}

export interface RunSectestOptions {
  configPath: string;
  overrides?: ContractLoadOverrides;
  layers?: Layer[];
  registry?: PluginRegistry;
  zapExecutor?: ZapExecutor;
  browserDriver?: BrowserDriver;
  llmClient?: LlmClient;
  env?: Record<string, string | undefined>;
  now?: Date;
}

export async function runSectest(options: RunSectestOptions): Promise<RunReport> {
  const registry = options.registry ?? createDefaultRegistry();
  const contract = await loadDomainContract(
    options.configPath,
    options.overrides,
    options.env,
  );
  const surface = await discoverTargetSurface(contract);
  const harTraffic = contract.resolvedHarPath
    ? await loadHarTraffic(contract.resolvedHarPath, surface, contract.har)
    : undefined;
  const credentialResolver = new CredentialResolver({
    personas: contract.personas,
    customProviders: registry.getCredentialProviders(),
    env: options.env,
    timeoutMs: contract.http.timeoutMs,
  });
  const personasMeta: Record<string, PersonaMeta> = {};
  for (const [name, personaCfg] of Object.entries(contract.personas)) {
    personasMeta[name] = {
      ...(personaCfg.tenant ? { tenant: personaCfg.tenant } : {}),
      ...(personaCfg.role ? { role: personaCfg.role } : {}),
    };
  }

  const engineResult = await executeEngineRun({
    surface,
    stage: contract.stage,
    registry,
    requestedLayers: options.layers,
    authz: contract.authz,
    input: contract.input,
    zap: contract.zap,
    zapExecutor: options.zapExecutor,
    browser: contract.browser,
    browserDriver: options.browserDriver,
    har: contract.har,
    harTraffic,
    exploratory: contract.exploratory,
    exploratoryTraceOut: contract.resolvedTraceOutPath,
    llmClient: options.llmClient,
    personasMeta,
    env: options.env,
    credentialResolver,
    pathParams: contract.pathParams,
    timeoutMs: contract.http.timeoutMs,
    concurrency: contract.http.concurrency,
    delayMs: contract.http.delayMs,
    toolVersion: TOOL_VERSION,
  });

  const { findings, warnings } = applyBaselines(
    engineResult.rawFindings,
    contract.baseline,
    options.now,
  );
  const gate = evaluatePolicyGate(findings, contract.policy.failOn);

  const skippedOperations = engineResult.operations.filter((o) => o.skipped).length;
  const checkedOperations = engineResult.operations.length - skippedOperations;

  return {
    toolVersion: TOOL_VERSION,
    summary: {
      targetName: surface.targetName,
      baseUrl: surface.baseUrl,
      stage: contract.stage,
      failOn: contract.policy.failOn,
      startedAt: engineResult.startedAt,
      finishedAt: engineResult.finishedAt,
      durationMs: engineResult.durationMs,
      totalOperations: engineResult.operations.length,
      checkedOperations,
      skippedOperations,
      ...gate,
    },
    findings,
    warnings,
    operations: engineResult.operations,
  };
}
