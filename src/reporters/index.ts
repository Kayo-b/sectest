import type { Reporter } from '../engine/types.js';
import { cliReporter } from './cli.js';
import { jsonReporter } from './json.js';
import { junitReporter } from './junit.js';
import { sarifReporter } from './sarif.js';

export { cliReporter, jsonReporter, junitReporter, sarifReporter };

export const BUILT_IN_REPORTERS: readonly Reporter[] = [
  cliReporter,
  jsonReporter,
  junitReporter,
  sarifReporter,
];
