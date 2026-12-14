import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import { READ_ONLY_METHODS, type SurfaceOperation } from '../../surface/types.js';

export const harReplayCheck: ActiveCheck = {
  id: 'har.replay',
  layer: 'har',
  prodSafe: false,
  description:
    'Replays authenticated 2xx HAR requests in test stage without credentials and across replayAsPersonas to detect auth bypasses and BOLA/IDOR on real QA resource IDs.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const traffic = ctx.harTraffic;
    if (!traffic || traffic.entries.length === 0) {
      return [];
    }

    const replayUnauth = ctx.har?.replayUnauthenticated ?? true;
    const replayPersonas = ctx.har?.replayAsPersonas ?? [];
    const replayMutating = ctx.har?.replayMutating ?? false;
    const maxRequests = ctx.har?.maxReplayRequests ?? 30;

    if (!replayUnauth && replayPersonas.length === 0) {
      return [];
    }

    const findings: RawFinding[] = [];
    const seenTargets = new Set<string>();
    let sentCount = 0;

    for (const entry of traffic.entries) {
      if (sentCount >= maxRequests) break;
      if (!entry.hadAuthentication) continue;
      if (entry.status < 200 || entry.status >= 300) continue;
      if (entry.matchedOperation?.isDeclaredPublic) continue;
      if (!replayMutating && !READ_ONLY_METHODS.has(entry.method)) continue;

      const targetKey = `${entry.method}|${entry.pathname}`;
      if (seenTargets.has(targetKey)) continue;
      seenTargets.add(targetKey);

      const op: SurfaceOperation = entry.matchedOperation ?? {
        method: entry.method,
        pathTemplate: entry.matchedPath,
        resolvedPath: entry.pathname,
        effectiveSecurity: [],
        effectiveAuth: { source: 'spec', schemes: [] },
        isDeclaredPublic: false,
        parameters: [],
        tags: ['har'],
      };

      // 1. Unauthenticated replay
      if (replayUnauth && sentCount < maxRequests) {
        sentCount += 1;
        const exchange = await ctx.probeClient.send({
          method: entry.method,
          path: entry.replayPath,
          headers: entry.replayHeaders,
          body: entry.requestBody,
          operation: op,
        });

        if (exchange.response.status >= 200 && exchange.response.status < 300) {
          findings.push({
            ruleId: 'har.replay-unauthenticated-access',
            layer: 'har',
            severity: 'critical',
            operation: {
              method: entry.method,
              path: entry.matchedPath,
              operationId: entry.matchedOperation?.operationId,
            },
            subjectKey: `har-unauth|concrete=${entry.pathname}`,
            message: `Replaying QA-captured authenticated request ${entry.method} ${entry.pathname} without credentials succeeded (${exchange.response.status})`,
            remediation:
              'Enforce authentication middleware on this route and reject unauthenticated requests with 401 or 403.',
            evidence: {
              request: exchange.request,
              response: exchange.response,
              details: {
                concretePath: entry.pathname,
                observedStatus: exchange.response.status,
              },
            },
            tags: ['test-only', 'har', 'auth', 'owasp-api2'],
          });
        }
      }

      // 2. Cross-persona replay (BOLA / IDOR)
      if (ctx.credentialResolver) {
        for (const personaName of replayPersonas) {
          if (sentCount >= maxRequests) break;
          sentCount += 1;

          const creds = await ctx.credentialResolver.resolve(personaName);
          const exchange = await ctx.probeClient.send({
            method: entry.method,
            path: entry.replayPath,
            headers: {
              ...entry.replayHeaders,
              ...(creds.headers ?? {}),
            },
            query: creds.query,
            body: entry.requestBody,
            operation: op,
          });

          if (exchange.response.status >= 200 && exchange.response.status < 300) {
            findings.push({
              ruleId: 'har.replay-cross-persona-access',
              layer: 'har',
              severity: 'critical',
              operation: {
                method: entry.method,
                path: entry.matchedPath,
                operationId: entry.matchedOperation?.operationId,
              },
              subjectKey: `persona=${personaName}|concrete=${entry.pathname}`,
              persona: personaName,
              message: `Cross-persona HAR replay (BOLA/IDOR): persona "${personaName}" succeeded (${exchange.response.status}) replaying QA-captured ${entry.method} ${entry.pathname}`,
              remediation:
                'Verify object-level tenant/resource ownership against the caller token claims and return 403 or 404 for cross-persona access.',
              evidence: {
                request: exchange.request,
                response: exchange.response,
                details: {
                  persona: personaName,
                  concretePath: entry.pathname,
                  observedStatus: exchange.response.status,
                },
              },
              tags: ['test-only', 'har', 'bola', 'idor', 'owasp-api1', 'cwe-639'],
            });
          }
        }
      }
    }

    return findings;
  },
};
