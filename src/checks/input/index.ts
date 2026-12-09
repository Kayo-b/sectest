import type { ActiveCheck } from '../../engine/types.js';
import { inputBoundaryCheck } from './boundary.js';

export { inputBoundaryCheck };
export { buildBaseJsonPayload, generateInputProbes, type InputProbeSpec } from './generator.js';

export const BUILT_IN_INPUT_CHECKS: readonly ActiveCheck[] = [
  inputBoundaryCheck,
];
