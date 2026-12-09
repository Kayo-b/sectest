import type { HttpMethod, SurfaceOperation, TargetSurface } from '../surface/types.js';

export type Stage = 'prod' | 'test';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Layer =
  | 'auth'
  | 'hygiene'
  | 'authz'
  | 'input'
  | 'browser'
  | 'external';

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

export interface CheckExecutionContext {
  surface: TargetSurface;
  stage: Stage;
  operations: SurfaceOperation[];
  probeClient: ProbeClientInterface;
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
 * Reserved extensibility seam for Change 2 (authz-matrix-engine) and enterprise auth adapters.
 */
export interface CredentialProvider {
  readonly type: string;
  resolve(personaName: string): Promise<{
    headers?: Record<string, string>;
    query?: Record<string, string>;
  }>;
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
