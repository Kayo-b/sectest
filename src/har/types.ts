import type { HttpMethod, SurfaceOperation } from '../surface/types.js';
import type { ProbeExchange } from '../engine/types.js';

export interface NormalizedHarEntry {
  method: HttpMethod;
  /** Concrete pathname + query (without sensitive query values in redacted display). */
  pathname: string;
  /** Concrete path + query used for live replay in test stage (non-auth query params only). */
  replayPath: string;
  /** Matched OpenAPI path template, or concrete pathname if shadow/undocumented. */
  matchedPath: string;
  matchedOperation?: SurfaceOperation;
  isShadowEndpoint: boolean;
  hadAuthentication: boolean;
  status: number;
  requestContentType?: string;
  requestBody?: string;
  /** Safe, non-auth headers suitable for replay. */
  replayHeaders: Record<string, string>;
  /** Redacted exchange ready for offline passive inspection or reporting. */
  exchange: ProbeExchange;
}

export interface HarTrafficSummary {
  filePath: string;
  totalEntries: number;
  inScopeEntries: number;
  shadowEndpoints: Array<{ method: HttpMethod; path: string }>;
  entries: NormalizedHarEntry[];
}
