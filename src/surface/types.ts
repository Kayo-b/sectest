export type HttpMethod =
  | 'GET'
  | 'HEAD'
  | 'OPTIONS'
  | 'POST'
  | 'PUT'
  | 'PATCH'
  | 'DELETE';

export const READ_ONLY_METHODS: ReadonlySet<HttpMethod> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
]);

export const ALL_HTTP_METHODS: readonly HttpMethod[] = [
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
];

export type SecuritySchemeKind =
  | 'http-bearer'
  | 'http-basic'
  | 'apiKey'
  | 'oauth2'
  | 'openIdConnect'
  | 'other';

export interface ResolvedSecurityScheme {
  name: string;
  kind: SecuritySchemeKind;
  in?: 'header' | 'query' | 'cookie';
  paramName?: string;
  scheme?: string;
}

/**
 * OpenAPI security requirement entry: all schemes in the array are ANDed;
 * multiple entries in `effectiveSecurity` are ORed.
 */
export type SecurityRequirementSet = ResolvedSecurityScheme[];

export type AuthSource = 'spec' | 'contract';

export interface EffectiveAuth {
  source: AuthSource;
  schemes: ResolvedSecurityScheme[];
}

export interface SurfaceWarning {
  code: 'DECLARED_AUTH_REDUNDANT';
  selector: string;
  message: string;
}

export interface ParameterSchemaHint {
  type?: string;
  format?: string;
  enum?: unknown[];
  default?: unknown;
  example?: unknown;
  minLength?: number;
  maxLength?: number;
}

export interface BodyPropertyHint {
  name: string;
  required: boolean;
  schema: ParameterSchemaHint;
}

export interface RequestBodySchemaHint {
  contentType: 'application/json';
  required: boolean;
  properties: BodyPropertyHint[];
}

export interface OperationParameter {
  name: string;
  in: 'path' | 'query' | 'header' | 'cookie';
  required: boolean;
  schema?: ParameterSchemaHint;
}

export interface SurfaceOperation {
  method: HttpMethod;
  pathTemplate: string;
  resolvedPath: string;
  operationId?: string;
  effectiveSecurity: SecurityRequirementSet[];
  effectiveAuth: EffectiveAuth;
  isDeclaredPublic: boolean;
  publicReason?: string;
  parameters: OperationParameter[];
  requestBody?: RequestBodySchemaHint;
  tags: string[];
}

export interface TargetSurface {
  targetName: string;
  baseUrl: string;
  openApiPath: string;
  openApiVersion: string;
  securitySchemes: Record<string, ResolvedSecurityScheme>;
  operations: SurfaceOperation[];
  warnings?: SurfaceWarning[];
}
