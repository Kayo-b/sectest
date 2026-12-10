import type { RawFinding, Severity } from '../../engine/types.js';
import { redactText, redactUrl } from '../../http/redactor.js';
import {
  ALL_HTTP_METHODS,
  type HttpMethod,
  type SurfaceOperation,
  type TargetSurface,
} from '../../surface/types.js';
import type { ZapJsonReport } from './zap-types.js';

function normalizePath(p: string): string {
  if (!p || p === '/') return '/';
  return p.replace(/\/+$/, '');
}

function stripHtmlTags(text: string | undefined): string {
  if (!text) return '';
  return text
    .replace(/<\/?(?:p|br|li|ul|ol|div)[^>]*>/gi, ' ')
    .replace(/<[^>]+>/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function mapZapRiskToSeverity(riskcode: string | number | undefined): Severity {
  const numeric = typeof riskcode === 'number' ? riskcode : Number(riskcode);
  switch (numeric) {
    case 3:
      return 'high';
    case 2:
      return 'medium';
    case 1:
      return 'low';
    default:
      return 'info';
  }
}

function normalizeMethod(rawMethod: string | undefined): HttpMethod {
  const upper = (rawMethod ?? 'GET').trim().toUpperCase();
  return (ALL_HTTP_METHODS as readonly string[]).includes(upper)
    ? (upper as HttpMethod)
    : 'GET';
}

function templateToRegex(pathTemplate: string): RegExp {
  const normalized = normalizePath(pathTemplate);
  const escaped = normalized
    .split('/')
    .map((seg) => {
      if (/^\{[^}]+\}$/.test(seg)) {
        return '[^/]+';
      }
      return seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('/');
  return new RegExp(`^${escaped}$`);
}

function literalSegmentCount(pathTemplate: string): number {
  return normalizePath(pathTemplate)
    .split('/')
    .filter((s) => s.length > 0 && !/^\{[^}]+\}$/.test(s)).length;
}

export function matchZapUrlToSurface(
  rawUri: string | undefined,
  rawMethod: string | undefined,
  surface: TargetSurface,
): { method: HttpMethod; path: string; operationId?: string } {
  const method = normalizeMethod(rawMethod);
  let pathname = '/';
  if (rawUri) {
    try {
      pathname = normalizePath(new URL(rawUri).pathname);
    } catch {
      pathname = normalizePath(rawUri.split('?')[0] ?? '/');
    }
  }

  // Prefer exact literal match on same method
  const exact = surface.operations.find(
    (op) => op.method === method && normalizePath(op.pathTemplate) === pathname,
  );
  if (exact) {
    return {
      method: exact.method,
      path: exact.pathTemplate,
      operationId: exact.operationId,
    };
  }

  // Otherwise match parameterized OpenAPI templates (most specific literal segments first)
  const candidates: SurfaceOperation[] = surface.operations
    .filter((op) => op.method === method && templateToRegex(op.pathTemplate).test(pathname))
    .sort((a, b) => literalSegmentCount(b.pathTemplate) - literalSegmentCount(a.pathTemplate));

  const best = candidates[0];
  if (best) {
    return {
      method: best.method,
      path: best.pathTemplate,
      operationId: best.operationId,
    };
  }

  return { method, path: pathname };
}

export function parseZapReport(
  report: ZapJsonReport,
  surface: TargetSurface,
  excludePluginIds: string[] = [],
): RawFinding[] {
  const excluded = new Set(excludePluginIds.map((id) => id.trim()));
  const findings: RawFinding[] = [];
  const sites = Array.isArray(report.site) ? report.site : [];

  for (const site of sites) {
    const alerts = Array.isArray(site.alerts) ? site.alerts : [];
    for (const alert of alerts) {
      const pluginId = String(alert.pluginid ?? alert.alertRef ?? 'unknown').trim();
      if (excluded.has(pluginId)) {
        continue;
      }

      const severity = mapZapRiskToSeverity(alert.riskcode);
      const alertName = alert.name ?? alert.alert ?? `ZAP Alert ${pluginId}`;
      const remediation =
        stripHtmlTags(alert.solution) ||
        'Review the OWASP ZAP alert details and remediate the affected web/API control.';
      const cweNum = Number(alert.cweid);
      const tags = ['test-only', 'external', 'zap'];
      if (Number.isInteger(cweNum) && cweNum > 0) {
        tags.push(`cwe-${cweNum}`);
      }

      const instances =
        Array.isArray(alert.instances) && alert.instances.length > 0
          ? alert.instances
          : [{ uri: site['@name'] ?? surface.baseUrl, method: 'GET' }];

      const seenForAlert = new Set<string>();
      for (const inst of instances) {
        const matchedOp = matchZapUrlToSurface(inst.uri, inst.method, surface);
        const dedupKey = `${matchedOp.method}|${matchedOp.path}`;
        if (seenForAlert.has(dedupKey)) {
          continue;
        }
        seenForAlert.add(dedupKey);

        const safeUri = inst.uri ? redactUrl(inst.uri) : redactUrl(surface.baseUrl);
        const safeEvidence = inst.evidence ? redactText(inst.evidence, 240) : undefined;
        const safeOther = inst.otherinfo ? redactText(inst.otherinfo, 240) : undefined;
        const safeAttack = inst.attack ? redactText(inst.attack, 160) : undefined;

        const details: Record<string, string | number | boolean> = {
          pluginId,
          alertName,
          url: safeUri,
        };
        if (inst.param) details.param = inst.param;
        if (safeAttack) details.attack = safeAttack;
        if (safeEvidence) details.evidence = safeEvidence;
        if (safeOther) details.otherInfo = safeOther;

        findings.push({
          ruleId: `zap.${pluginId}`,
          layer: 'external',
          severity,
          operation: matchedOp,
          message: `ZAP [${pluginId}] ${alertName} on ${matchedOp.method} ${matchedOp.path}`,
          remediation,
          evidence: {
            request: {
              method: matchedOp.method,
              url: safeUri,
              headers: {},
            },
            details,
          },
          tags,
        });
      }
    }
  }

  return findings;
}
