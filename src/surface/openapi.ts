import SwaggerParser from '@apidevtools/swagger-parser';
import {
  formatDeclaredAuthSelector,
  pathMatchesSegmentPrefix,
  type DeclaredAuthEntryConfig,
  type PublicRouteConfig,
  type ResolvedDomainContract,
} from '../config/schema.js';
import { SectestError } from '../engine/types.js';
import {
  ALL_HTTP_METHODS,
  type BodyPropertyHint,
  type HttpMethod,
  type OperationParameter,
  type ParameterSchemaHint,
  type RequestBodySchemaHint,
  type ResolvedSecurityScheme,
  type SecurityRequirementSet,
  type SurfaceOperation,
  type SurfaceWarning,
  type TargetSurface,
} from './types.js';
import { materializePath } from './sentinels.js';

interface OpenApiSecuritySchemeObj {
  type?: string;
  scheme?: string;
  in?: string;
  name?: string;
}

interface OpenApiSchemaObj {
  type?: string | string[];
  format?: string;
  enum?: unknown[];
  default?: unknown;
  example?: unknown;
  minLength?: number;
  maxLength?: number;
  required?: string[];
  properties?: Record<string, OpenApiSchemaObj>;
  allOf?: OpenApiSchemaObj[];
}

interface OpenApiParameterObj {
  name?: string;
  in?: string;
  required?: boolean;
  example?: unknown;
  schema?: OpenApiSchemaObj;
}

interface OpenApiRequestBodyObj {
  required?: boolean;
  content?: Record<string, { schema?: OpenApiSchemaObj }>;
}

interface OpenApiOperationObj {
  operationId?: string;
  parameters?: OpenApiParameterObj[];
  requestBody?: OpenApiRequestBodyObj;
  security?: Array<Record<string, string[]>>;
  tags?: string[];
}

interface OpenApiPathItemObj {
  parameters?: OpenApiParameterObj[];
  [method: string]: unknown;
}

interface OpenApiDocumentObj {
  openapi?: string;
  swagger?: string;
  security?: Array<Record<string, string[]>>;
  components?: {
    securitySchemes?: Record<string, OpenApiSecuritySchemeObj>;
  };
  paths?: Record<string, OpenApiPathItemObj>;
}

function normalizePath(p: string): string {
  if (p === '/') {
    return '/';
  }
  return p.replace(/\/+$/, '');
}

function parseSecuritySchemes(
  rawSchemes: Record<string, OpenApiSecuritySchemeObj> | undefined,
): Record<string, ResolvedSecurityScheme> {
  const result: Record<string, ResolvedSecurityScheme> = {};
  if (!rawSchemes) {
    return result;
  }

  for (const [name, def] of Object.entries(rawSchemes)) {
    if (!def || typeof def !== 'object') {
      continue;
    }
    const type = def.type;
    if (type === 'http') {
      const schemeLower = def.scheme?.toLowerCase();
      if (schemeLower === 'bearer') {
        result[name] = { name, kind: 'http-bearer', scheme: 'bearer', in: 'header', paramName: 'Authorization' };
      } else if (schemeLower === 'basic') {
        result[name] = { name, kind: 'http-basic', scheme: 'basic', in: 'header', paramName: 'Authorization' };
      } else {
        result[name] = { name, kind: 'other', scheme: def.scheme };
      }
    } else if (type === 'apiKey') {
      const location =
        def.in === 'header' || def.in === 'query' || def.in === 'cookie'
          ? def.in
          : 'header';
      result[name] = {
        name,
        kind: 'apiKey',
        in: location,
        paramName: def.name ?? 'X-Api-Key',
      };
    } else if (type === 'oauth2') {
      result[name] = { name, kind: 'oauth2', in: 'header', paramName: 'Authorization' };
    } else if (type === 'openIdConnect') {
      result[name] = { name, kind: 'openIdConnect', in: 'header', paramName: 'Authorization' };
    } else {
      result[name] = { name, kind: 'other' };
    }
  }

  return result;
}

function resolveEffectiveSecurity(
  operationSecurity: Array<Record<string, string[]>> | undefined,
  globalSecurity: Array<Record<string, string[]>> | undefined,
  schemes: Record<string, ResolvedSecurityScheme>,
): SecurityRequirementSet[] {
  const rawRequirements =
    operationSecurity !== undefined ? operationSecurity : globalSecurity;

  if (!rawRequirements || rawRequirements.length === 0) {
    return [];
  }

  // Per OpenAPI spec, an empty `{}` object in security[] indicates anonymous access is permitted.
  if (rawRequirements.some((req) => Object.keys(req).length === 0)) {
    return [];
  }

  const resolved: SecurityRequirementSet[] = [];
  for (const req of rawRequirements) {
    const reqSchemes: ResolvedSecurityScheme[] = [];
    for (const schemeName of Object.keys(req)) {
      const scheme = schemes[schemeName];
      if (scheme) {
        reqSchemes.push(scheme);
      } else {
        reqSchemes.push({ name: schemeName, kind: 'other' });
      }
    }
    if (reqSchemes.length > 0) {
      resolved.push(reqSchemes);
    }
  }

  return resolved;
}

function normalizeSchemaType(rawType: string | string[] | undefined): string | undefined {
  if (typeof rawType === 'string') return rawType;
  if (Array.isArray(rawType)) {
    return rawType.find((t) => t !== 'null');
  }
  return undefined;
}

function toParameterSchemaHint(
  rawSchema: OpenApiSchemaObj | undefined,
  fallbackExample?: unknown,
): ParameterSchemaHint | undefined {
  if (!rawSchema && fallbackExample === undefined) {
    return undefined;
  }
  return {
    type: normalizeSchemaType(rawSchema?.type),
    format: rawSchema?.format,
    enum: rawSchema?.enum,
    default: rawSchema?.default,
    example: fallbackExample ?? rawSchema?.example,
    minLength: typeof rawSchema?.minLength === 'number' ? rawSchema.minLength : undefined,
    maxLength: typeof rawSchema?.maxLength === 'number' ? rawSchema.maxLength : undefined,
  };
}

function collectObjectSchemaProps(
  schema: OpenApiSchemaObj,
  propsOut: Map<string, ParameterSchemaHint>,
  requiredOut: Set<string>,
): void {
  if (Array.isArray(schema.allOf)) {
    for (const part of schema.allOf) {
      if (part && typeof part === 'object') {
        collectObjectSchemaProps(part, propsOut, requiredOut);
      }
    }
  }

  if (Array.isArray(schema.required)) {
    for (const r of schema.required) {
      if (typeof r === 'string') requiredOut.add(r);
    }
  }

  if (schema.properties && typeof schema.properties === 'object') {
    for (const [propName, propSchema] of Object.entries(schema.properties)) {
      if (!propSchema || typeof propSchema !== 'object') continue;
      const hint = toParameterSchemaHint(propSchema);
      if (hint) {
        propsOut.set(propName, hint);
      }
    }
  }
}

function extractJsonRequestBody(
  rawBody: OpenApiRequestBodyObj | undefined,
): RequestBodySchemaHint | undefined {
  if (!rawBody || !rawBody.content) return undefined;

  const jsonEntry =
    rawBody.content['application/json'] ??
    Object.entries(rawBody.content).find(([ct]) =>
      ct.toLowerCase().startsWith('application/json'),
    )?.[1];
  const schema = jsonEntry?.schema;
  if (!schema || typeof schema !== 'object') return undefined;

  const propsMap = new Map<string, ParameterSchemaHint>();
  const requiredSet = new Set<string>();
  collectObjectSchemaProps(schema, propsMap, requiredSet);
  if (propsMap.size === 0) return undefined;

  const properties: BodyPropertyHint[] = Array.from(propsMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, propSchema]) => ({
      name,
      required: requiredSet.has(name),
      schema: propSchema,
    }));

  return {
    contentType: 'application/json',
    required: Boolean(rawBody.required),
    properties,
  };
}

function mergeParameters(
  pathParams: OpenApiParameterObj[] | undefined,
  opParams: OpenApiParameterObj[] | undefined,
): OperationParameter[] {
  const merged = new Map<string, OperationParameter>();

  const add = (list: OpenApiParameterObj[] | undefined) => {
    if (!list) return;
    for (const raw of list) {
      if (!raw?.name) continue;
      if (
        raw.in !== 'path' &&
        raw.in !== 'query' &&
        raw.in !== 'header' &&
        raw.in !== 'cookie'
      ) {
        continue;
      }
      const schema = toParameterSchemaHint(raw.schema, raw.example);
      merged.set(`${raw.in}:${raw.name}`, {
        name: raw.name,
        in: raw.in,
        required: Boolean(raw.required || raw.in === 'path'),
        schema,
      });
    }
  };

  add(pathParams);
  add(opParams);
  return Array.from(merged.values());
}

function findPublicRoute(
  publicRoutes: PublicRouteConfig[],
  method: HttpMethod,
  pathTemplate: string,
): PublicRouteConfig | undefined {
  const normalizedTarget = normalizePath(pathTemplate);
  return publicRoutes.find(
    (r) => r.method === method && normalizePath(r.path) === normalizedTarget,
  );
}

function deduplicateSchemes(schemes: ResolvedSecurityScheme[]): ResolvedSecurityScheme[] {
  const seen = new Map<string, ResolvedSecurityScheme>();
  for (const s of schemes) {
    const key = `${s.kind}:${s.in ?? ''}:${s.paramName ?? s.name}`;
    if (!seen.has(key)) {
      seen.set(key, s);
    }
  }
  return Array.from(seen.values());
}

function declaredAuthToScheme(entry: DeclaredAuthEntryConfig): ResolvedSecurityScheme {
  if (entry.scheme === 'api-key') {
    const headerName = entry.header!;
    return {
      name: `declared:api-key:${headerName}`,
      kind: 'apiKey',
      in: 'header',
      paramName: headerName,
    };
  }
  if (entry.scheme === 'basic') {
    return {
      name: 'declared:basic',
      kind: 'http-basic',
      scheme: 'basic',
      in: 'header',
      paramName: 'Authorization',
    };
  }
  return {
    name: 'declared:bearer',
    kind: 'http-bearer',
    scheme: 'bearer',
    in: 'header',
    paramName: 'Authorization',
  };
}

function matchesDeclaredAuth(
  op: SurfaceOperation,
  entry: DeclaredAuthEntryConfig,
): boolean {
  if (entry.operationId) {
    return op.operationId === entry.operationId;
  }
  if (entry.method && entry.path) {
    return (
      op.method === entry.method &&
      normalizePath(op.pathTemplate) === normalizePath(entry.path)
    );
  }
  if (entry.pathPrefix) {
    return pathMatchesSegmentPrefix(op.pathTemplate, entry.pathPrefix);
  }
  return false;
}

function applyDeclaredAuthOverrides(
  operations: SurfaceOperation[],
  declaredAuth: DeclaredAuthEntryConfig[],
): SurfaceWarning[] {
  const warnings: SurfaceWarning[] = [];

  for (const entry of declaredAuth) {
    const selector = formatDeclaredAuthSelector(entry);
    const matched = operations.filter((op) => matchesDeclaredAuth(op, entry));

    if (matched.length === 0) {
      throw new SectestError(
        `declaredAuth entry (${selector}) matched zero operations in OpenAPI specification`,
        'CONFIG_INVALID',
        2,
      );
    }

    for (const op of matched) {
      if (op.isDeclaredPublic) {
        throw new SectestError(
          `declaredAuth entry (${selector}) conflicts with publicRoutes entry (${op.method} ${op.pathTemplate})`,
          'CONFIG_INVALID',
          2,
        );
      }

      if (op.effectiveSecurity.length > 0) {
        warnings.push({
          code: 'DECLARED_AUTH_REDUNDANT',
          selector,
          message: `declaredAuth entry (${selector}) is redundant for ${op.method} ${op.pathTemplate}: OpenAPI spec already declares security; spec security is used`,
        });
        continue;
      }

      const declaredScheme = declaredAuthToScheme(entry);
      const existing = op.effectiveAuth.source === 'contract' ? op.effectiveAuth.schemes : [];
      op.effectiveAuth = {
        source: 'contract',
        schemes: deduplicateSchemes([...existing, declaredScheme]),
      };
    }
  }

  return warnings;
}

export async function discoverTargetSurface(
  contract: ResolvedDomainContract,
): Promise<TargetSurface> {
  let doc: OpenApiDocumentObj;
  try {
    doc = (await SwaggerParser.dereference(
      contract.resolvedOpenApiPath,
    )) as unknown as OpenApiDocumentObj;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new SectestError(
      `Failed to parse OpenAPI specification "${contract.resolvedOpenApiPath}": ${message}`,
      'OPENAPI_PARSE_ERROR',
      2,
    );
  }

  if (!doc || typeof doc !== 'object' || !doc.openapi || !doc.openapi.startsWith('3.')) {
    throw new SectestError(
      `Unsupported OpenAPI version in "${contract.resolvedOpenApiPath}": expected OpenAPI 3.0 or 3.1 (found "${doc?.openapi ?? doc?.swagger ?? 'unknown'}")`,
      'OPENAPI_UNSUPPORTED',
      2,
    );
  }

  const securitySchemes = parseSecuritySchemes(doc.components?.securitySchemes);
  const operations: SurfaceOperation[] = [];
  const paths = doc.paths ?? {};

  for (const [pathTemplate, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') {
      continue;
    }

    for (const method of ALL_HTTP_METHODS) {
      const op = pathItem[method.toLowerCase()] as OpenApiOperationObj | undefined;
      if (!op || typeof op !== 'object') {
        continue;
      }

      const parameters = mergeParameters(pathItem.parameters, op.parameters);
      const requestBody = extractJsonRequestBody(op.requestBody);
      const effectiveSecurity = resolveEffectiveSecurity(
        op.security,
        doc.security,
        securitySchemes,
      );
      const publicEntry = findPublicRoute(contract.publicRoutes, method, pathTemplate);
      const resolvedPath = materializePath(
        pathTemplate,
        parameters,
        contract.pathParams,
      );

      operations.push({
        method,
        pathTemplate,
        resolvedPath,
        operationId: op.operationId,
        effectiveSecurity,
        effectiveAuth: {
          source: 'spec',
          schemes: deduplicateSchemes(effectiveSecurity.flat()),
        },
        isDeclaredPublic: Boolean(publicEntry),
        publicReason: publicEntry?.reason,
        parameters,
        requestBody,
        tags: Array.isArray(op.tags) ? op.tags : [],
      });
    }
  }

  const warnings = applyDeclaredAuthOverrides(operations, contract.declaredAuth ?? []);

  return {
    targetName: contract.target.name,
    baseUrl: contract.target.baseUrl,
    openApiPath: contract.resolvedOpenApiPath,
    openApiVersion: doc.openapi,
    securitySchemes,
    operations,
    warnings,
  };
}
