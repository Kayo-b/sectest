import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';

export const harShadowEndpointCheck: ActiveCheck = {
  id: 'har.shadow-endpoint',
  layer: 'har',
  prodSafe: true,
  description:
    'Flags in-scope API endpoints observed in HAR traffic that are missing from the OpenAPI specification.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const traffic = ctx.harTraffic;
    if (!traffic || traffic.entries.length === 0) {
      return [];
    }

    const detectShadow = ctx.har?.detectShadowEndpoints ?? true;
    if (!detectShadow) {
      return [];
    }

    const findings: RawFinding[] = [];
    const seen = new Set<string>();

    for (const entry of traffic.entries) {
      if (!entry.isShadowEndpoint) continue;
      const key = `${entry.method}|${entry.pathname}`;
      if (seen.has(key)) continue;
      seen.add(key);

      findings.push({
        ruleId: 'har.shadow-endpoint',
        layer: 'har',
        severity: 'medium',
        operation: {
          method: entry.method,
          path: entry.pathname,
        },
        message: `Undocumented shadow endpoint observed in QA HAR traffic: ${entry.method} ${entry.pathname} (not in OpenAPI specification)`,
        remediation:
          'Document this endpoint in the OpenAPI specification with explicit security schemes, or retire/restrict it if unintended.',
        evidence: {
          request: entry.exchange.request,
          response: entry.exchange.response,
          details: {
            observedStatus: entry.status,
            hadAuthentication: entry.hadAuthentication,
          },
        },
        tags: ['prod-safe', 'har', 'shadow-api', 'owasp-api9'],
      });
    }

    return findings;
  },
};
