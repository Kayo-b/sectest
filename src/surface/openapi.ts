import SwaggerParser from '@apidevtools/swagger-parser';
import type { ResolvedDomainContract, PublicRouteConfig } from '../config/schema.js';
import { SectestError } from '../engine/types.js';
import {
  ALL_HTTP_METHODS,
  type HttpMethod,
  type OperationParameter,
  type ParameterSchemaHint,
  type ResolvedSecurityScheme,
  type SecurityRequirementSet,
  type SurfaceOperation,
  type TargetSurface,
} from './types.js';
import { materializePath } from './sentinels.js';

interface OpenApiSecuritySchemeObj {
  type?: string;
  scheme?: string;
  in?: string;
  name?: string;
}

interface OpenApiParameterObj {
  name?: string;
  in?: string;
  required?: boolean;
  example?: unknown;
  schema?: {
    type?: string;
    format?: string;
    enum?: unknown[];
    default?: unknown;
    example?: unknown;
  };
}

interface OpenApiOperationObj {
  operationId?: string;
  parameters?: OpenApiParameterObj[];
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
      const schema: ParameterSchemaHint | undefined = raw.schema
        ? {
            type: raw.schema.type,
            format: raw.schema.format,
            enum: raw.schema.enum,
            default: raw.schema.default,
            example: raw.example ?? raw.schema.example,
          }
        : raw.example !== undefined
          ? { example: raw.example }
          : undefined;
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
        isDeclaredPublic: Boolean(publicEntry),
        publicReason: publicEntry?.reason,
        parameters,
        tags: Array.isArray(op.tags) ? op.tags : [],
      });
    }
  }

  return {
    targetName: contract.target.name,
    baseUrl: contract.target.baseUrl,
    openApiPath: contract.resolvedOpenApiPath,
    openApiVersion: doc.openapi,
    securitySchemes,
    operations,
  };
}
