import { SectestError, type ActiveCheck, type CheckExecutionContext, type RawFinding } from '../../engine/types.js';
import { inspectBrowserSnapshot } from './inspectors.js';
import { createPlaywrightBrowserDriver } from './playwright-adapter.js';

export const browserSecurityCheck: ActiveCheck = {
  id: 'browser.security',
  layer: 'browser',
  prodSafe: false,
  description:
    'Inspects web UI routes in test stage for CSP, clickjacking/nosniff headers, session cookie attributes, and web-storage token exposure.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const explicitlyRequested = Boolean(ctx.explicitLayers?.includes('browser'));
    if (!ctx.browser && !explicitlyRequested) {
      return [];
    }

    if (!ctx.browser || ctx.browser.routes.length === 0) {
      throw new SectestError(
        'Layer "browser" was explicitly requested, but sectest.yaml defines no browser.routes',
        'CONFIG_INVALID',
        2,
      );
    }

    const driver = ctx.browserDriver ?? createPlaywrightBrowserDriver();
    const snapshots = await driver.capture({
      baseUrl: ctx.browser.baseUrl ?? ctx.surface.baseUrl,
      routes: ctx.browser.routes,
      storageStatePath: ctx.browser.storageStatePath,
      timeoutMs: ctx.browser.timeoutMs,
    });

    const findings: RawFinding[] = [];
    for (const snapshot of snapshots) {
      findings.push(
        ...inspectBrowserSnapshot(snapshot, {
          sessionCookiePatterns: ctx.browser.sessionCookiePatterns,
        }),
      );
    }
    return findings;
  },
};
