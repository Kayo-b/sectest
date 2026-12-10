import type { ZapConfig } from '../../config/schema.js';
import type { ActiveCheck, CheckExecutionContext, RawFinding } from '../../engine/types.js';
import { createDefaultZapExecutor } from './zap-executor.js';
import { parseZapReport } from './zap-parser.js';
import type { ZapAuthHeaderInjection } from './zap-types.js';

const DEFAULT_ZAP_CONFIG: ZapConfig = {
  mode: 'passive',
  runner: 'docker',
  image: 'ghcr.io/zaproxy/zaproxy:stable',
  binaryPath: 'zap.sh',
  timeoutMs: 300_000,
  maxRuleDurationInMins: 2,
  excludePluginIds: [],
};

export const zapHeadlessCheck: ActiveCheck = {
  id: 'external.zap',
  layer: 'external',
  prodSafe: false,
  description:
    'Runs an OpenAPI-scoped headless OWASP ZAP Automation Framework scan in test stage and normalizes alerts into sectest findings.',

  async run(ctx: CheckExecutionContext): Promise<RawFinding[]> {
    const explicitlyRequested = Boolean(ctx.explicitLayers?.includes('external'));
    if (!ctx.zap && !explicitlyRequested) {
      return [];
    }

    const config: ZapConfig = ctx.zap ?? DEFAULT_ZAP_CONFIG;
    let authHeader: ZapAuthHeaderInjection | undefined;

    if (config.persona && ctx.credentialResolver) {
      const creds = await ctx.credentialResolver.resolve(config.persona);
      if (creds.headers) {
        const firstEntry = Object.entries(creds.headers)[0];
        if (firstEntry) {
          authHeader = {
            headerName: firstEntry[0],
            headerValue: firstEntry[1],
          };
        }
      }
    }

    const executor = ctx.zapExecutor ?? createDefaultZapExecutor();
    const result = await executor.execute({
      surface: ctx.surface,
      config,
      authHeader,
    });

    return parseZapReport(result.report, ctx.surface, config.excludePluginIds);
  },
};
