import type { ActiveCheck } from '../../engine/types.js';
import { harPassiveAuditCheck } from './passive.js';
import { harShadowEndpointCheck } from './shadow.js';
import { harReplayCheck } from './replay.js';

export { harPassiveAuditCheck, harShadowEndpointCheck, harReplayCheck };

export const BUILT_IN_HAR_CHECKS: readonly ActiveCheck[] = [
  harPassiveAuditCheck,
  harShadowEndpointCheck,
  harReplayCheck,
];
