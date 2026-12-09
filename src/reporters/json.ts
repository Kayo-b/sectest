import type { Reporter, RunReport } from '../engine/types.js';

export const jsonReporter: Reporter = {
  format: 'json',

  render(report: RunReport): string {
    return JSON.stringify(report, null, 2);
  },
};
