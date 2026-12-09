import type { PassiveInspector } from '../../engine/types.js';
import { stackTraceInspector } from './stack-trace.js';
import { corsInspector } from './cors.js';
import { secretLeakInspector } from './secret-leak.js';

export { stackTraceInspector, corsInspector, secretLeakInspector };

export const BUILT_IN_PASSIVE_INSPECTORS: readonly PassiveInspector[] = [
  stackTraceInspector,
  corsInspector,
  secretLeakInspector,
];
