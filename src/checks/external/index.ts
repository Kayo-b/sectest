import type { ActiveCheck } from '../../engine/types.js';
import { zapHeadlessCheck } from './zap-check.js';

export * from './zap-types.js';
export { buildZapPlan, ZAP_AUTH_HEADER_ENV, ZAP_AUTH_VALUE_ENV } from './zap-plan.js';
export {
  mapZapRiskToSeverity,
  matchZapUrlToSurface,
  parseZapReport,
} from './zap-parser.js';
export { buildZapCommand, createDefaultZapExecutor } from './zap-executor.js';
export { zapHeadlessCheck };

export const BUILT_IN_EXTERNAL_CHECKS: readonly ActiveCheck[] = [
  zapHeadlessCheck,
];
