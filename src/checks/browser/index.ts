import type { ActiveCheck } from '../../engine/types.js';
import { browserSecurityCheck } from './check.js';

export * from './types.js';
export {
  inspectBrowserSnapshot,
  inspectCookies,
  inspectCspAndHeaders,
  inspectWebStorage,
} from './inspectors.js';
export {
  createPlaywrightBrowserDriver,
  inspectPlaywrightPage,
  type DynamicModuleLoader,
  type InspectPlaywrightPageOptions,
} from './playwright-adapter.js';
export { browserSecurityCheck };

export const BUILT_IN_BROWSER_CHECKS: readonly ActiveCheck[] = [
  browserSecurityCheck,
];
