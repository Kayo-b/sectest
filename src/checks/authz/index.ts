import type { ActiveCheck } from '../../engine/types.js';
import { authzMatrixCheck } from './matrix.js';
import { unmappedOperationCheck } from './coverage.js';

export { authzMatrixCheck, unmappedOperationCheck };
export { resolveAuthzRuleOperation, validateAuthzRulesAgainstSurface } from './match.js';

export const BUILT_IN_AUTHZ_CHECKS: readonly ActiveCheck[] = [
  authzMatrixCheck,
  unmappedOperationCheck,
];
