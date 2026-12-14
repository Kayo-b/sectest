import {
  ALL_HTTP_METHODS,
  type HttpMethod,
  type SurfaceOperation,
} from '../../surface/types.js';
import type {
  CheckExecutionContext,
  RawFinding,
  Severity,
} from '../../engine/types.js';
import { REDACTED, redactHeaders, redactText, redactUrl } from '../../http/redactor.js';
import { matchZapUrlToSurface } from '../external/zap-parser.js';
import type { LedgerEntry, LlmToolDefinition } from './types.js';

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);
const RULE_SUFFIX_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$|^[a-z0-9]$/;
const BLOCKED_CUSTOM_HEADERS = new Set(['host', 'content-length', 'transfer-encoding']);
const AUTH_HEADERS = new Set(['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'api-key', 'x-auth-token']);

export const EXPLORATORY_TOOL_DEFINITIONS: LlmToolDefinition[] = [
  {
    type: 'function',
    function: {
      name: 'list_surface_operations',
      description:
        'List OpenAPI operations discovered for the target API. Supports an optional substring filter on method, path, or operationId.',
      parameters: {
        type: 'object',
        properties: {
          filter: {
            type: 'string',
            description: 'Optional case-insensitive substring filter',
          },
          limit: {
            type: 'integer',
            description: 'Max operations to return (default 50, max 100)',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'list_personas',
      description:
        'List available authentication personas (name, tenant, role metadata only). Credentials are injected automatically by the sandbox when you pass a persona name to probe_endpoint.',
      parameters: {
        type: 'object',
        properties: {},
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'inspect_har_samples',
      description:
        'Inspect redacted real QA traffic captured in HAR format, including shadow endpoints and observed resource IDs/paths.',
      parameters: {
        type: 'object',
        properties: {
          filter: {
            type: 'string',
            description: 'Optional case-insensitive substring filter on path or method',
          },
          limit: {
            type: 'integer',
            description: 'Max samples to return (default 20, max 50)',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'probe_endpoint',
      description:
        'Send a single HTTP request to the target API (strictly locked to the target host; path must start with "/"). Returns a verified exchangeId (e.g. "ex-1") and a redacted response snapshot.',
      parameters: {
        type: 'object',
        required: ['method', 'path'],
        properties: {
          method: {
            type: 'string',
            enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'],
          },
          path: {
            type: 'string',
            description: 'Relative path starting with "/" (no scheme or host, e.g. "/v1/accounts/123/users")',
          },
          persona: {
            type: 'string',
            description: 'Optional persona name from list_personas; omit for unauthenticated probe',
          },
          headers: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description: 'Optional extra non-Host request headers',
          },
          query: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description: 'Optional query string parameters',
          },
          body: {
            description: 'Optional request body (JSON object or raw string)',
          },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'report_finding',
      description:
        'Record a verified security finding backed by a real exchangeId returned by probe_endpoint during this run. Hallucinated or unknown exchangeIds are rejected.',
      parameters: {
        type: 'object',
        required: ['exchangeId', 'ruleSuffix', 'severity', 'title', 'message', 'remediation'],
        properties: {
          exchangeId: {
            type: 'string',
            description: 'Exact exchangeId returned by probe_endpoint (e.g. "ex-1")',
          },
          ruleSuffix: {
            type: 'string',
            description: 'Lowercase kebab-case rule suffix (e.g. "bola-cross-tenant-read", "bfla-admin-access", "mass-assignment")',
          },
          severity: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low', 'info'],
          },
          title: {
            type: 'string',
            description: 'Short finding title',
          },
          message: {
            type: 'string',
            description: 'Clear explanation of what was observed in the cited exchange',
          },
          remediation: {
            type: 'string',
            description: 'Actionable engineering fix',
          },
          targetTenant: {
            type: 'string',
            description: 'Optional target tenant affected',
          },
        },
      },
    },
  },
];

export interface ExploratoryToolGatewayOptions {
  ctx: CheckExecutionContext;
  maxRequests: number;
  knownSecretValues?: string[];
}

export interface ExploratoryToolGateway {
  executeTool(name: string, args: Record<string, unknown>): Promise<unknown>;
  getRequestsUsed(): number;
  getFindings(): RawFinding[];
  getRejectedFindingsCount(): number;
  getLedgerEntries(): LedgerEntry[];
  scrubString(text: string): string;
  scrubUnknown<T>(value: T): T;
}

function validateRelativeTargetPath(rawPath: string, baseUrl: string): string | undefined {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    return 'path must be a non-empty string starting with "/"';
  }
  if (!rawPath.startsWith('/')) {
    return `Sandbox rejected off-host or relative path "${rawPath}": path must start with "/"`;
  }
  if (rawPath.startsWith('//') || rawPath.includes('://') || rawPath.includes('\\')) {
    return `Sandbox rejected path "${rawPath}": absolute URLs, protocol-relative paths ("//"), and backslashes are forbidden`;
  }
  if (/[\r\n\0]/.test(rawPath)) {
    return 'Sandbox rejected path containing control characters';
  }
  try {
    const base = new URL(baseUrl);
    const resolved = new URL(rawPath, base);
    if (resolved.origin !== base.origin) {
      return `Sandbox rejected path "${rawPath}": resolved origin "${resolved.origin}" differs from target origin "${base.origin}"`;
    }
  } catch {
    return `Sandbox rejected malformed path "${rawPath}"`;
  }
  return undefined;
}

function splitPathAndQuery(rawPath: string): {
  pathname: string;
  inlineQuery: Record<string, string>;
} {
  const qIdx = rawPath.indexOf('?');
  if (qIdx === -1) {
    return { pathname: rawPath, inlineQuery: {} };
  }
  const pathname = rawPath.slice(0, qIdx) || '/';
  const inlineQuery: Record<string, string> = {};
  const sp = new URLSearchParams(rawPath.slice(qIdx + 1));
  for (const [k, v] of sp.entries()) {
    inlineQuery[k] = v;
  }
  return { pathname, inlineQuery };
}

function redactRelativePath(rawPath: string, baseUrl: string): string {
  const redactedFull = redactUrl(`${baseUrl.replace(/\/+$/, '')}${rawPath}`, 2000);
  try {
    const parsed = new URL(redactedFull);
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return redactText(rawPath, 500);
  }
}

function makeSyntheticOperation(method: HttpMethod, pathTemplate: string): SurfaceOperation {
  return {
    method,
    pathTemplate,
    resolvedPath: pathTemplate,
    parameters: [],
    effectiveSecurity: [],
    effectiveAuth: { source: 'spec', schemes: [] },
    isDeclaredPublic: false,
    tags: ['exploratory'],
  };
}

export function createExploratoryToolGateway(
  options: ExploratoryToolGatewayOptions,
): ExploratoryToolGateway {
  const { ctx, maxRequests } = options;
  const ledger = new Map<string, LedgerEntry>();
  const findings: RawFinding[] = [];
  const secretValues = new Set<string>();
  let requestsUsed = 0;
  let rejectedFindingsCount = 0;

  for (const s of options.knownSecretValues ?? []) {
    if (s && s.length >= 4) {
      secretValues.add(s);
    }
  }

  function recordSecret(raw: string | undefined): void {
    if (!raw) return;
    const trimmed = raw.trim();
    if (trimmed.length >= 4) {
      secretValues.add(trimmed);
    }
    // Also record bare token after "Bearer " / "Basic "
    const bearerMatch = /^(?:Bearer|Basic)\s+(.+)$/i.exec(trimmed);
    if (bearerMatch?.[1] && bearerMatch[1].trim().length >= 4) {
      secretValues.add(bearerMatch[1].trim());
    }
  }

  function scrubString(text: string): string {
    let out = redactText(text, Math.max(text.length, 4000));
    for (const secret of secretValues) {
      if (out.includes(secret)) {
        out = out.split(secret).join(REDACTED);
      }
    }
    return out;
  }

  function scrubUnknown<T>(value: T): T {
    if (typeof value === 'string') {
      return scrubString(value) as T;
    }
    if (Array.isArray(value)) {
      return value.map((item) => scrubUnknown(item)) as T;
    }
    if (value !== null && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = scrubUnknown(v);
      }
      return out as T;
    }
    return value;
  }

  function handleListSurfaceOperations(args: Record<string, unknown>): unknown {
    const filter =
      typeof args.filter === 'string' && args.filter.trim().length > 0
        ? args.filter.trim().toLowerCase()
        : undefined;
    const rawLimit = typeof args.limit === 'number' && Number.isFinite(args.limit)
      ? Math.trunc(args.limit)
      : 50;
    const limit = Math.max(1, Math.min(100, rawLimit));

    const matched = ctx.surface.operations.filter((op) => {
      if (!filter) return true;
      return (
        op.pathTemplate.toLowerCase().includes(filter) ||
        op.method.toLowerCase().includes(filter) ||
        (op.operationId?.toLowerCase().includes(filter) ?? false)
      );
    });

    return {
      totalOperations: ctx.surface.operations.length,
      matchedCount: matched.length,
      operations: matched.slice(0, limit).map((op) => ({
        method: op.method,
        path: op.pathTemplate,
        operationId: op.operationId,
        isDeclaredPublic: op.isDeclaredPublic,
        requiresAuth: op.effectiveAuth.schemes.length > 0,
        parameters: op.parameters.map((p) => ({
          name: p.name,
          in: p.in,
          required: p.required,
          type: p.schema?.type,
        })),
        hasJsonBody: Boolean(op.requestBody?.contentType),
        ...(op.requestBody?.properties.length
          ? { jsonBodyFields: op.requestBody.properties.map((prop) => prop.name) }
          : {}),
      })),
    };
  }

  function handleListPersonas(): unknown {
    const meta = ctx.personasMeta ?? {};
    const personas = Object.entries(meta).map(([name, info]) => ({
      name,
      ...(info.tenant ? { tenant: info.tenant } : {}),
      ...(info.role ? { role: info.role } : {}),
    }));
    return {
      personas,
      note: 'Pass a persona name to probe_endpoint to authenticate automatically; credentials are never exposed.',
    };
  }

  function handleInspectHarSamples(args: Record<string, unknown>): unknown {
    const har = ctx.harTraffic;
    if (!har) {
      return {
        available: false,
        message: 'No HAR traffic file was provided for this run.',
        samples: [],
      };
    }

    const filter =
      typeof args.filter === 'string' && args.filter.trim().length > 0
        ? args.filter.trim().toLowerCase()
        : undefined;
    const rawLimit = typeof args.limit === 'number' && Number.isFinite(args.limit)
      ? Math.trunc(args.limit)
      : 20;
    const limit = Math.max(1, Math.min(50, rawLimit));

    const filtered = har.entries.filter((entry) => {
      if (!filter) return true;
      return (
        entry.pathname.toLowerCase().includes(filter) ||
        entry.matchedPath.toLowerCase().includes(filter) ||
        entry.method.toLowerCase().includes(filter)
      );
    });

    return {
      available: true,
      totalEntries: har.totalEntries,
      inScopeEntries: har.inScopeEntries,
      shadowEndpoints: har.shadowEndpoints,
      samples: filtered.slice(0, limit).map((entry) => ({
        method: entry.method,
        path: scrubString(redactRelativePath(entry.pathname, ctx.surface.baseUrl)),
        matchedPath: entry.matchedPath,
        isShadowEndpoint: entry.isShadowEndpoint,
        hadAuthentication: entry.hadAuthentication,
        status: entry.status,
        requestBodyExcerpt: entry.requestBody
          ? scrubString(redactText(entry.requestBody, 300))
          : undefined,
        responseBodyExcerpt: entry.exchange.response.bodyExcerpt
          ? scrubString(redactText(entry.exchange.response.bodyExcerpt, 300))
          : undefined,
      })),
    };
  }

  async function handleProbeEndpoint(args: Record<string, unknown>): Promise<unknown> {
    const rawMethod = typeof args.method === 'string' ? args.method.trim().toUpperCase() : '';
    if (!(ALL_HTTP_METHODS as readonly string[]).includes(rawMethod)) {
      return {
        error: `Invalid HTTP method "${String(args.method ?? '')}". Expected one of: ${ALL_HTTP_METHODS.join(', ')}`,
      };
    }
    const method = rawMethod as HttpMethod;

    const rawPath = typeof args.path === 'string' ? args.path.trim() : '';
    const pathError = validateRelativeTargetPath(rawPath, ctx.surface.baseUrl);
    if (pathError) {
      return { error: pathError };
    }

    if (requestsUsed >= maxRequests) {
      return {
        error: `Request budget exhausted (${requestsUsed}/${maxRequests}). Do not issue more probes; report any verified findings using existing exchangeIds and conclude.`,
        requestsUsed,
        maxRequests,
      };
    }

    const persona =
      typeof args.persona === 'string' && args.persona.trim().length > 0
        ? args.persona.trim()
        : undefined;

    const headers: Record<string, string> = {};
    if (args.headers && typeof args.headers === 'object' && !Array.isArray(args.headers)) {
      for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
        if (typeof v !== 'string') continue;
        const lower = k.toLowerCase();
        if (BLOCKED_CUSTOM_HEADERS.has(lower)) continue;
        if (persona && AUTH_HEADERS.has(lower)) continue;
        headers[k] = v;
      }
    }

    const { pathname, inlineQuery } = splitPathAndQuery(rawPath);
    const query: Record<string, string> = { ...inlineQuery };
    if (args.query && typeof args.query === 'object' && !Array.isArray(args.query)) {
      for (const [k, v] of Object.entries(args.query as Record<string, unknown>)) {
        if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
          query[k] = String(v);
        }
      }
    }

    if (persona) {
      const knownPersonas = ctx.personasMeta ?? {};
      if (!(persona in knownPersonas)) {
        return {
          error: `Unknown persona "${persona}". Call list_personas to see valid persona names.`,
        };
      }
      if (!ctx.credentialResolver) {
        return {
          error: `Cannot resolve persona "${persona}": no CredentialResolver configured.`,
        };
      }
      try {
        const creds = await ctx.credentialResolver.resolve(persona);
        if (creds.headers) {
          for (const [k, v] of Object.entries(creds.headers)) {
            recordSecret(v);
            headers[k] = v;
          }
        }
        if (creds.query) {
          for (const [k, v] of Object.entries(creds.query)) {
            recordSecret(v);
            query[k] = v;
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          error: `Failed to authenticate as persona "${persona}": ${scrubString(msg)}`,
        };
      }
    }

    let bodyStr: string | undefined;
    if (args.body !== undefined && args.body !== null) {
      if (typeof args.body === 'string') {
        bodyStr = args.body;
      } else {
        bodyStr = JSON.stringify(args.body);
        const hasContentType = Object.keys(headers).some(
          (k) => k.toLowerCase() === 'content-type',
        );
        if (!hasContentType) {
          headers['Content-Type'] = 'application/json';
        }
      }
    }

    const matchedRef = matchZapUrlToSurface(
      `${ctx.surface.baseUrl}${pathname}`,
      method,
      ctx.surface,
    );
    const matchedOperation = ctx.surface.operations.find(
      (op) => op.method === matchedRef.method && op.pathTemplate === matchedRef.path,
    );
    const operation = matchedOperation ?? makeSyntheticOperation(method, matchedRef.path);

    requestsUsed += 1;
    const exchangeId = `ex-${requestsUsed}`;

    try {
      const exchange = await ctx.probeClient.send({
        method,
        path: pathname,
        headers,
        query: Object.keys(query).length > 0 ? query : undefined,
        body: bodyStr,
        operation,
      });

      const entry: LedgerEntry = {
        exchangeId,
        method,
        concretePath: rawPath,
        matchedPath: matchedRef.path,
        matchedOperation,
        persona,
        exchange,
      };
      ledger.set(exchangeId, entry);

      const safeHeaders = redactHeaders(exchange.response.headers);
      const safeBody = scrubString(redactText(exchange.rawBody, 800));
      const safePath = scrubString(redactRelativePath(rawPath, ctx.surface.baseUrl));

      return {
        exchangeId,
        method,
        path: safePath,
        matchedOperation: `${matchedRef.method} ${matchedRef.path}`,
        persona: persona ?? 'unauthenticated',
        status: exchange.response.status,
        statusText: exchange.response.statusText,
        headers: safeHeaders,
        bodyExcerpt: safeBody,
        requestsUsed,
        requestsRemaining: maxRequests - requestsUsed,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        error: `Probe ${exchangeId} (${method} ${pathname}) failed: ${scrubString(msg)}`,
        requestsUsed,
        requestsRemaining: maxRequests - requestsUsed,
      };
    }
  }

  function handleReportFinding(args: Record<string, unknown>): unknown {
    const exchangeId =
      typeof args.exchangeId === 'string' ? args.exchangeId.trim() : '';
    const entry = exchangeId ? ledger.get(exchangeId) : undefined;
    if (!entry) {
      rejectedFindingsCount += 1;
      return {
        accepted: false,
        error: `Unknown exchangeId "${exchangeId}". Every finding MUST cite a valid exchangeId returned by probe_endpoint in this run.`,
      };
    }

    const ruleSuffix =
      typeof args.ruleSuffix === 'string' ? args.ruleSuffix.trim().toLowerCase() : '';
    if (!RULE_SUFFIX_PATTERN.test(ruleSuffix)) {
      rejectedFindingsCount += 1;
      return {
        accepted: false,
        error: `Invalid ruleSuffix "${ruleSuffix}". Must be lowercase kebab-case matching ^[a-z0-9-]+$.`,
      };
    }

    const severity =
      typeof args.severity === 'string' ? args.severity.trim().toLowerCase() : '';
    if (!VALID_SEVERITIES.has(severity as Severity)) {
      rejectedFindingsCount += 1;
      return {
        accepted: false,
        error: `Invalid severity "${severity}". Expected one of: critical, high, medium, low, info.`,
      };
    }

    const title = typeof args.title === 'string' ? args.title.trim() : '';
    const message = typeof args.message === 'string' ? args.message.trim() : '';
    const remediation =
      typeof args.remediation === 'string' ? args.remediation.trim() : '';
    if (!title || !message || !remediation) {
      rejectedFindingsCount += 1;
      return {
        accepted: false,
        error: 'report_finding requires non-empty title, message, and remediation.',
      };
    }

    const targetTenant =
      typeof args.targetTenant === 'string' && args.targetTenant.trim().length > 0
        ? args.targetTenant.trim()
        : undefined;

    const combinedMessage = message.toLowerCase().startsWith(title.toLowerCase())
      ? message
      : `${title}: ${message}`;

    const ruleId = `exploratory.${ruleSuffix}`;
    const safeConcretePath = scrubString(
      redactRelativePath(entry.concretePath, ctx.surface.baseUrl),
    );

    const finding: RawFinding = {
      ruleId,
      layer: 'exploratory',
      severity: severity as Severity,
      operation: {
        method: entry.method,
        path: entry.matchedPath,
        operationId: entry.matchedOperation?.operationId,
      },
      subjectKey: `${entry.exchangeId}:${entry.persona ?? 'unauthenticated'}`,
      persona: entry.persona,
      targetTenant,
      message: scrubString(redactText(combinedMessage, 600)),
      remediation: scrubString(redactText(remediation, 600)),
      evidence: {
        request: {
          ...entry.exchange.request,
          url: scrubString(entry.exchange.request.url),
          headers: redactHeaders(entry.exchange.request.headers),
        },
        response: {
          ...entry.exchange.response,
          headers: redactHeaders(entry.exchange.response.headers),
          bodyExcerpt: entry.exchange.response.bodyExcerpt
            ? scrubString(entry.exchange.response.bodyExcerpt)
            : undefined,
        },
        details: {
          exchangeId: entry.exchangeId,
          concretePath: safeConcretePath,
          persona: entry.persona ?? 'unauthenticated',
          verifiedByLedger: true,
        },
      },
      tags: ['test-only', 'exploratory', 'ai-assisted'],
    };

    findings.push(finding);

    return {
      accepted: true,
      ruleId,
      exchangeId: entry.exchangeId,
      operation: `${entry.method} ${entry.matchedPath}`,
    };
  }

  return {
    async executeTool(name: string, args: Record<string, unknown>): Promise<unknown> {
      switch (name) {
        case 'list_surface_operations':
          return handleListSurfaceOperations(args);
        case 'list_personas':
          return handleListPersonas();
        case 'inspect_har_samples':
          return handleInspectHarSamples(args);
        case 'probe_endpoint':
          return handleProbeEndpoint(args);
        case 'report_finding':
          return handleReportFinding(args);
        default:
          return {
            error: `Unknown tool "${name}". Allowed tools: list_surface_operations, list_personas, inspect_har_samples, probe_endpoint, report_finding.`,
          };
      }
    },
    getRequestsUsed: () => requestsUsed,
    getFindings: () => [...findings],
    getRejectedFindingsCount: () => rejectedFindingsCount,
    getLedgerEntries: () => Array.from(ledger.values()),
    scrubString,
    scrubUnknown,
  };
}
