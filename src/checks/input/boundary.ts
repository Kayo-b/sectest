import type { InputConfig, InputProbeKind } from '../../config/schema.js';
import type {
  ActiveCheck,
  CheckExecutionContext,
  RawFinding,
  ResolvedCredentials,
} from '../../engine/types.js';
import type { SurfaceOperation } from '../../surface/types.js';
import { generateInputProbes } from './generator.js';

const DEFAULT_INPUT_CONFIG: InputConfig = {
  defaultMaxLength: 16_384,
  maxProbesPerOperation: 12,
  probes: ['nul-byte', 'length-limit', 'type-confusion'],
  excludeOperations: [],
};

function isExcluded(op: SurfaceOperation, excludeList: string[]): boolean {
  if (excludeList.length === 0) return false;
  const methodPath = `${op.method} ${op.pathTemplate}`;
  return excludeList.some(
    (entry) =>
      (op.operationId !== undefined && entry === op.operationId) ||
      entry.toUpperCase() === methodPath.toUpperCase(),
  );
}

function ruleIdForServerError(kind: InputProbeKind): string {
  switch (kind) {
    case 'nul-byte':
      return 'input.nul-byte-server-error';
    case 'length-limit':
      return 'input.length-limit-server-error';
    case 'type-confusion':
      return 'input.type-confusion-server-error';
  }
}

function ruleIdForAccepted(kind: InputProbeKind): string {
  switch (kind) {
    case 'nul-byte':
      return 'input.nul-byte-accepted';
    case 'length-limit':
      return 'input.length-limit-missing';
    case 'type-confusion':
      return 'input.type-confusion-accepted';
  }
}

function remediationFor(kind: InputProbeKind): string {
  switch (kind) {
    case 'nul-byte':
      return 'Reject NUL bytes (%00 / \\u0000) during request validation with 400 or 422 before passing input to downstream parsers or databases.';
    case 'length-limit':
      return 'Enforce explicit maximum string length bounds in request validation (matching OpenAPI maxLength) and return 400, 413, or 422 on oversized inputs.';
    case 'type-confusion':
      return 'Validate parameter and JSON field types strictly against the OpenAPI schema and return 400 or 422 instead of coercing or crashing.';
  }
}

export const inputBoundaryCheck: ActiveCheck = {
  id: 'input.boundary',
  layer: 'input',
  prodSafe: false,
  description:
    'Executes bounded, deterministic OpenAPI-driven NUL-byte, length-limit, and type-confusion probes in test stage.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const explicitlyRequested = Boolean(ctx.explicitLayers?.includes('input'));
    if (!ctx.input && !explicitlyRequested) {
      return [];
    }

    const config: InputConfig = ctx.input ?? DEFAULT_INPUT_CONFIG;
    let authCreds: ResolvedCredentials | undefined;
    if (config.persona && ctx.credentialResolver) {
      authCreds = await ctx.credentialResolver.resolve(config.persona);
    }

    const findings: RawFinding[] = [];

    for (const op of ctx.operations) {
      if (isExcluded(op, config.excludeOperations)) {
        continue;
      }

      const probes = generateInputProbes(op, config, ctx.pathParams);
      if (probes.length === 0) {
        continue;
      }

      let authBlockedForOp = false;

      for (const probe of probes) {
        if (authBlockedForOp) {
          break;
        }

        const useAuth = !op.isDeclaredPublic && authCreds !== undefined;
        const headers: Record<string, string> = {
          ...(probe.headers ?? {}),
          ...(useAuth ? authCreds?.headers ?? {} : {}),
        };
        const query: Record<string, string> | undefined =
          probe.query || (useAuth && authCreds?.query)
            ? {
                ...(probe.query ?? {}),
                ...(useAuth ? authCreds?.query ?? {} : {}),
              }
            : undefined;

        const exchange = await ctx.probeClient.send({
          method: op.method,
          path: probe.path,
          headers,
          query,
          rawQuery: probe.rawQuery,
          body: probe.body,
          operation: op,
        });

        const status = exchange.response.status;
        const subjectKey = `probe=${probe.kind}|field=${probe.location}:${probe.fieldName}`;

        if ((status === 401 || status === 403) && useAuth) {
          authBlockedForOp = true;
          findings.push({
            ruleId: 'input.probe-blocked-by-auth',
            layer: 'input',
            severity: 'low',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey: `persona=${config.persona}`,
            persona: config.persona,
            message: `Input boundary probe using persona "${config.persona}" received ${status} on ${op.method} ${op.pathTemplate} before reaching input validation`,
            remediation:
              'Configure an authorized input.persona (or exclude this operation in input.excludeOperations) so input validation logic is actually exercised.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                persona: config.persona ?? '',
                observedStatus: status,
              },
            },
            tags: ['test-only', 'input', 'sanity'],
          });
          continue;
        }

        if (status >= 500) {
          findings.push({
            ruleId: ruleIdForServerError(probe.kind),
            layer: 'input',
            severity: 'high',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey,
            persona: useAuth ? config.persona : undefined,
            message: `Input probe (${probe.kind}) on ${probe.location} field "${probe.fieldName}" triggered server error (${status}) on ${op.method} ${op.pathTemplate}`,
            remediation: remediationFor(probe.kind),
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                probeKind: probe.kind,
                location: probe.location,
                field: probe.fieldName,
                ...(probe.probeLength !== undefined ? { probeLength: probe.probeLength } : {}),
                observedStatus: status,
              },
            },
            tags: ['test-only', 'input', 'cwe-20'],
          });
          continue;
        }

        if (status >= 200 && status < 300) {
          findings.push({
            ruleId: ruleIdForAccepted(probe.kind),
            layer: 'input',
            severity: 'medium',
            operation: {
              method: op.method,
              path: op.pathTemplate,
              operationId: op.operationId,
            },
            subjectKey,
            persona: useAuth ? config.persona : undefined,
            message: `Input probe (${probe.kind}) on ${probe.location} field "${probe.fieldName}" was accepted (${status}) on ${op.method} ${op.pathTemplate}`,
            remediation: remediationFor(probe.kind),
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                probeKind: probe.kind,
                location: probe.location,
                field: probe.fieldName,
                ...(probe.probeLength !== undefined ? { probeLength: probe.probeLength } : {}),
                observedStatus: status,
              },
            },
            tags: ['test-only', 'input', 'cwe-20'],
          });
        }
      }
    }

    return findings;
  },
};
