import type { InputConfig, InputProbeKind } from '../../config/schema.js';
import {
  materializePath,
  resolveJsonBaseValueForSchema,
  resolveSentinelForSchema,
} from '../../surface/sentinels.js';
import type {
  ParameterSchemaHint,
  RequestBodySchemaHint,
  SurfaceOperation,
} from '../../surface/types.js';

const MAX_BODY_OVERSIZED_LENGTH = 65_536;
const MAX_URL_OVERSIZED_LENGTH = 4_096;

export type InputFieldLocation = 'path' | 'query' | 'body';

export interface InputProbeSpec {
  kind: InputProbeKind;
  location: InputFieldLocation;
  fieldName: string;
  path: string;
  query?: Record<string, string>;
  rawQuery?: string;
  body?: string;
  headers?: Record<string, string>;
  probeLength?: number;
}

export function buildBaseJsonPayload(
  requestBody: RequestBodySchemaHint,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  for (const prop of requestBody.properties) {
    if (prop.required) {
      payload[prop.name] = resolveJsonBaseValueForSchema(prop.schema);
    }
  }
  return payload;
}

function buildPathWithRawOverride(
  operation: SurfaceOperation,
  paramName: string,
  rawEncodedSegment: string,
  baseOverrides: Record<string, string>,
): string {
  const pathParamByName = new Map(
    operation.parameters.filter((p) => p.in === 'path').map((p) => [p.name, p]),
  );

  return operation.pathTemplate.replace(/\{([^}]+)\}/g, (_match, name: string) => {
    if (name === paramName) {
      return rawEncodedSegment;
    }
    const override = baseOverrides[name];
    if (override !== undefined) {
      return encodeURIComponent(override);
    }
    const paramDef = pathParamByName.get(name);
    return encodeURIComponent(resolveSentinelForSchema(paramDef?.schema));
  });
}

function buildWrongJsonValue(schema?: ParameterSchemaHint): unknown | undefined {
  switch (schema?.type) {
    case 'integer':
    case 'number':
      return 'not-a-number';
    case 'boolean':
      return 'not-a-boolean';
    case 'string':
      return { unexpected: true };
    case 'array':
      return 'not-an-array';
    case 'object':
      return ['not-an-object'];
    default:
      return undefined;
  }
}

function buildWrongUrlParamValue(schema?: ParameterSchemaHint): string | undefined {
  switch (schema?.type) {
    case 'integer':
    case 'number':
      return 'not-a-number';
    case 'boolean':
      return 'not-a-boolean';
    default:
      return undefined;
  }
}

function isStringLike(schema?: ParameterSchemaHint): boolean {
  return !schema?.type || schema.type === 'string';
}

export function generateInputProbes(
  operation: SurfaceOperation,
  config: InputConfig,
  pathParamOverrides: Record<string, string> = {},
): InputProbeSpec[] {
  const enabled = new Set<InputProbeKind>(config.probes);
  const probes: InputProbeSpec[] = [];
  const cap = config.maxProbesPerOperation;

  const basePath = materializePath(
    operation.pathTemplate,
    operation.parameters,
    pathParamOverrides,
  );
  const baseJson = operation.requestBody
    ? buildBaseJsonPayload(operation.requestBody)
    : undefined;
  const baseBodyText = baseJson ? JSON.stringify(baseJson) : undefined;
  const jsonHeaders = baseJson ? { 'Content-Type': 'application/json' } : undefined;

  const pushProbe = (probe: InputProbeSpec): boolean => {
    if (probes.length >= cap) return false;
    probes.push(probe);
    return probes.length < cap;
  };

  // 1. Path parameters (deterministic alphabetical order)
  const pathParams = operation.parameters
    .filter((p) => p.in === 'path')
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const param of pathParams) {
    if (probes.length >= cap) return probes;

    if (enabled.has('nul-byte') && isStringLike(param.schema)) {
      if (
        !pushProbe({
          kind: 'nul-byte',
          location: 'path',
          fieldName: param.name,
          path: buildPathWithRawOverride(
            operation,
            param.name,
            'probe%00test',
            pathParamOverrides,
          ),
          body: baseBodyText,
          headers: jsonHeaders,
        })
      ) {
        return probes;
      }
    }

    if (enabled.has('length-limit') && isStringLike(param.schema)) {
      const targetLen = Math.min(
        (param.schema?.maxLength ?? MAX_URL_OVERSIZED_LENGTH - 1) + 1,
        MAX_URL_OVERSIZED_LENGTH,
      );
      if (
        !pushProbe({
          kind: 'length-limit',
          location: 'path',
          fieldName: param.name,
          path: buildPathWithRawOverride(
            operation,
            param.name,
            'a'.repeat(targetLen),
            pathParamOverrides,
          ),
          body: baseBodyText,
          headers: jsonHeaders,
          probeLength: targetLen,
        })
      ) {
        return probes;
      }
    }

    if (enabled.has('type-confusion')) {
      const wrong = buildWrongUrlParamValue(param.schema);
      if (wrong !== undefined) {
        if (
          !pushProbe({
            kind: 'type-confusion',
            location: 'path',
            fieldName: param.name,
            path: buildPathWithRawOverride(
              operation,
              param.name,
              encodeURIComponent(wrong),
              pathParamOverrides,
            ),
            body: baseBodyText,
            headers: jsonHeaders,
          })
        ) {
          return probes;
        }
      }
    }
  }

  // 2. Query parameters (deterministic alphabetical order)
  const queryParams = operation.parameters
    .filter((p) => p.in === 'query')
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const param of queryParams) {
    if (probes.length >= cap) return probes;

    if (enabled.has('nul-byte') && isStringLike(param.schema)) {
      if (
        !pushProbe({
          kind: 'nul-byte',
          location: 'query',
          fieldName: param.name,
          path: basePath,
          rawQuery: `${encodeURIComponent(param.name)}=probe%00test`,
          body: baseBodyText,
          headers: jsonHeaders,
        })
      ) {
        return probes;
      }
    }

    if (enabled.has('length-limit') && isStringLike(param.schema)) {
      const targetLen = Math.min(
        (param.schema?.maxLength ?? MAX_URL_OVERSIZED_LENGTH - 1) + 1,
        MAX_URL_OVERSIZED_LENGTH,
      );
      if (
        !pushProbe({
          kind: 'length-limit',
          location: 'query',
          fieldName: param.name,
          path: basePath,
          query: { [param.name]: 'a'.repeat(targetLen) },
          body: baseBodyText,
          headers: jsonHeaders,
          probeLength: targetLen,
        })
      ) {
        return probes;
      }
    }

    if (enabled.has('type-confusion')) {
      const wrong = buildWrongUrlParamValue(param.schema);
      if (wrong !== undefined) {
        if (
          !pushProbe({
            kind: 'type-confusion',
            location: 'query',
            fieldName: param.name,
            path: basePath,
            query: { [param.name]: wrong },
            body: baseBodyText,
            headers: jsonHeaders,
          })
        ) {
          return probes;
        }
      }
    }
  }

  // 3. JSON requestBody properties (already sorted alphabetically)
  if (operation.requestBody && baseJson) {
    for (const prop of operation.requestBody.properties) {
      if (probes.length >= cap) return probes;

      if (enabled.has('nul-byte') && isStringLike(prop.schema)) {
        const mutated = { ...baseJson, [prop.name]: 'probe\u0000test' };
        if (
          !pushProbe({
            kind: 'nul-byte',
            location: 'body',
            fieldName: prop.name,
            path: basePath,
            body: JSON.stringify(mutated),
            headers: { 'Content-Type': 'application/json' },
          })
        ) {
          return probes;
        }
      }

      if (enabled.has('length-limit') && isStringLike(prop.schema)) {
        const targetLen = Math.min(
          (prop.schema.maxLength ?? config.defaultMaxLength) + 1,
          MAX_BODY_OVERSIZED_LENGTH,
        );
        const mutated = { ...baseJson, [prop.name]: 'a'.repeat(targetLen) };
        if (
          !pushProbe({
            kind: 'length-limit',
            location: 'body',
            fieldName: prop.name,
            path: basePath,
            body: JSON.stringify(mutated),
            headers: { 'Content-Type': 'application/json' },
            probeLength: targetLen,
          })
        ) {
          return probes;
        }
      }

      if (enabled.has('type-confusion')) {
        const wrong = buildWrongJsonValue(prop.schema);
        if (wrong !== undefined) {
          const mutated = { ...baseJson, [prop.name]: wrong };
          if (
            !pushProbe({
              kind: 'type-confusion',
              location: 'body',
              fieldName: prop.name,
              path: basePath,
              body: JSON.stringify(mutated),
              headers: { 'Content-Type': 'application/json' },
            })
          ) {
            return probes;
          }
        }
      }
    }
  }

  return probes;
}
