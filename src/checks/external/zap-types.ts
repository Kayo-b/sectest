import type { ZapConfig } from '../../config/schema.js';
import type { TargetSurface } from '../../surface/types.js';

export interface ZapJsonInstance {
  uri?: string;
  method?: string;
  param?: string;
  attack?: string;
  evidence?: string;
  otherinfo?: string;
}

export interface ZapJsonAlert {
  pluginid?: string;
  alertRef?: string;
  alert?: string;
  name?: string;
  riskcode?: string | number;
  confidence?: string | number;
  riskdesc?: string;
  desc?: string;
  solution?: string;
  reference?: string;
  cweid?: string | number;
  wascid?: string | number;
  instances?: ZapJsonInstance[];
}

export interface ZapJsonSite {
  '@name'?: string;
  '@host'?: string;
  '@port'?: string;
  '@ssl'?: string;
  alerts?: ZapJsonAlert[];
}

export interface ZapJsonReport {
  '@version'?: string;
  '@generated'?: string;
  site?: ZapJsonSite[];
}

export interface ZapAuthHeaderInjection {
  headerName: string;
  headerValue: string;
}

export interface ZapExecutionInput {
  surface: TargetSurface;
  config: ZapConfig;
  authHeader?: ZapAuthHeaderInjection;
}

export interface ZapExecutionOutput {
  report: ZapJsonReport;
  planYaml: string;
}

export interface ZapExecutor {
  execute(input: ZapExecutionInput): Promise<ZapExecutionOutput>;
}
