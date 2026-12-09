import type { ActiveCheck } from '../../engine/types.js';
import {
  missingCredentialCheck,
  undeclaredPublicRouteCheck,
} from './unauthenticated.js';
import { emptyCredentialCheck } from './empty-credential.js';
import { invalidCredentialCheck } from './invalid-credential.js';

export {
  undeclaredPublicRouteCheck,
  missingCredentialCheck,
  emptyCredentialCheck,
  invalidCredentialCheck,
};

export const BUILT_IN_AUTH_CHECKS: readonly ActiveCheck[] = [
  undeclaredPublicRouteCheck,
  missingCredentialCheck,
  emptyCredentialCheck,
  invalidCredentialCheck,
];
