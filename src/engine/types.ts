import type { AuthSource, HttpMethod, SurfaceOperation, TargetSurface } from '../surface/types.js';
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

export type Stage = 'prod' | 'test';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Layer =
  | 'auth'
  | 'hygiene'
  | 'authz'
  | 'input'
  | 'browser'
  | 'external'
  | 'har'
  | 'exploratory';

export type FindingStatus = 'active' | 'suppressed';

export type ExitCode = 0 | 1 | 2;

export interface RedactedRequestSnapshot {
  method: HttpMethod;
  url: string;
  headers: Record<string, string>;
}

export interface RedactedResponseSnapshot {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  bodyExcerpt?: string;
}

export interface FindingEvidence {
  request?: RedactedRequestSnapshot;
  response?: RedactedResponseSnapshot;
  details?: Record<string, string | number | boolean>;
}

export interface FindingOperationRef {
  method: HttpMethod;
  path: string;
  operationId?: string;
}

export interface RawFinding {
  ruleId: string;
  layer: Layer;
  severity: Severity;
  operation: FindingOperationRef;
  /** Optional discriminator (e.g. persona/targetTenant) to separate multi-persona findings on one operation. */
  subjectKey?: string;
  persona?: string;
  targetTenant?: string;
  authSource?: AuthSource;
  message: string;
  remediation: string;
  evidence: FindingEvidence;
  tags: string[];
}

export interface FindingSuppression {
  reason: string;
  expires: string;
}

export interface Finding extends RawFinding {
  status: FindingStatus;
  fingerprint: string;
  suppression?: FindingSuppression;
}

export interface ProbeRequest {
  method: HttpMethod;
  path: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  /** Optional pre-encoded raw query string appended without re-encoding (e.g. for %00 probes). */
  rawQuery?: string;
  body?: string;
  operation: SurfaceOperation;
}

export interface ProbeExchange {
  request: RedactedRequestSnapshot;
  response: RedactedResponseSnapshot;
  rawBody: string;
  rawHeaders: Record<string, string>;
  durationMs: number;
}

export interface ProbeClientInterface {
  readonly stage: Stage;
  send(request: ProbeRequest): Promise<ProbeExchange>;
}

export interface ResolvedCredentials {
  headers?: Record<string, string>;
  query?: Record<string, string>;
}

export interface CredentialResolverInterface {
  resolve(personaName: string): Promise<ResolvedCredentials>;
}

export interface PersonaMeta {
  tenant?: string;
  role?: string;
}

export interface CheckExecutionContext {
  surface: TargetSurface;
  stage: Stage;
  operations: SurfaceOperation[];
  probeClient: ProbeClientInterface;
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
  passiveInspectors?: PassiveInspector[];
  explicitLayers?: Layer[];
  credentialResolver?: CredentialResolverInterface;
  pathParams?: Record<string, string>;
}

export interface ActiveCheck {
  readonly id: string;
  readonly layer: Layer;
  readonly prodSafe: boolean;
  readonly description: string;
  run(ctx: CheckExecutionContext): Promise<RawFinding[]>;
}

export interface PassiveInspector {
  readonly id: string;
  readonly layer: 'hygiene';
  readonly description: string;
  inspect(exchange: ProbeExchange, operation: SurfaceOperation): RawFinding[];
}

/**
 * Pluggable credential provider seam for custom or enterprise auth adapters.
 */
export interface CredentialProvider {
  readonly type: string;
  resolve(
    personaName: string,
    config: Record<string, unknown>,
    env: Record<string, string | undefined>,
  ): Promise<ResolvedCredentials>;
}

export interface BaselineWarning {
  ruleId: string;
  target: string;
  expires: string;
  message: string;
}

export interface OperationExecutionRecord {
  method: HttpMethod;
  path: string;
  operationId?: string;
  skipped: boolean;
  skipReason?: string;
  findingCount: number;
}

export interface RunSummary {
  targetName: string;
  baseUrl: string;
  stage: Stage;
  failOn: Severity;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  totalOperations: number;
  checkedOperations: number;
  skippedOperations: number;
  activeFindings: number;
  suppressedFindings: number;
  bySeverity: Record<Severity, number>;
  passed: boolean;
  exitCode: ExitCode;
}

export interface RunReport {
  toolVersion: string;
  summary: RunSummary;
  findings: Finding[];
  warnings: BaselineWarning[];
  operations: OperationExecutionRecord[];
}

export interface Reporter {
  readonly format: string;
  render(report: RunReport): string;
}

export class SectestError extends Error {
  readonly exitCode: ExitCode;
  readonly code: string;

  constructor(message: string, code: string, exitCode: ExitCode = 2) {
    super(message);
    this.name = 'SectestError';
    this.code = code;
    this.exitCode = exitCode;
  }
}
