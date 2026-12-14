import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import type { SurfaceOperation } from '../../surface/types.js';

export const harPassiveAuditCheck: ActiveCheck = {
  id: 'har.passive',
  layer: 'har',
  prodSafe: true,
  description:
    'Runs all passive hygiene inspectors offline against recorded HAR responses with zero live HTTP traffic.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const traffic = ctx.harTraffic;
    if (!traffic || traffic.entries.length === 0) {
      return [];
    }

    const inspectors = ctx.passiveInspectors ?? [];
    if (inspectors.length === 0) {
      return [];
    }

    const findings: RawFinding[] = [];
    for (const entry of traffic.entries) {
      const syntheticOp: SurfaceOperation = entry.matchedOperation ?? {
        method: entry.method,
        pathTemplate: entry.matchedPath,
        resolvedPath: entry.pathname,
        effectiveSecurity: [],
        effectiveAuth: { source: 'spec', schemes: [] },
        isDeclaredPublic: false,
        parameters: [],
        tags: ['har'],
      };

      for (const inspector of inspectors) {
        const hits = inspector.inspect(entry.exchange, syntheticOp);
        for (const hit of hits) {
          findings.push({
            ...hit,
            tags: Array.from(new Set([...hit.tags, 'har-offline'])),
          });
        }
      }
    }

    return findings;
  },
};
