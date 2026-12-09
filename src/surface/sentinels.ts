import type { OperationParameter, ParameterSchemaHint } from './types.js';

export const SENTINEL_UUID = '00000000-0000-4000-8000-000000000001';
export const SENTINEL_STRING = 'sectest-probe';
export const SENTINEL_INTEGER = '0';
export const SENTINEL_BOOLEAN = 'false';
export const SENTINEL_EMAIL = 'probe@sectest.invalid';
export const SENTINEL_DATE = '2026-01-01';
export const SENTINEL_DATETIME = '2026-01-01T00:00:00Z';

export function resolveSentinelForSchema(schema?: ParameterSchemaHint): string {
  if (!schema) {
    return SENTINEL_STRING;
  }

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return String(schema.enum[0]);
  }
  if (schema.example !== undefined && schema.example !== null) {
    return String(schema.example);
  }
  if (schema.default !== undefined && schema.default !== null) {
    return String(schema.default);
  }

  switch (schema.format) {
    case 'uuid':
      return SENTINEL_UUID;
    case 'email':
      return SENTINEL_EMAIL;
    case 'date':
      return SENTINEL_DATE;
    case 'date-time':
      return SENTINEL_DATETIME;
    default:
      break;
  }

  switch (schema.type) {
    case 'integer':
    case 'number':
      return SENTINEL_INTEGER;
    case 'boolean':
      return SENTINEL_BOOLEAN;
    default:
      return SENTINEL_STRING;
  }
}

export function materializePath(
  pathTemplate: string,
  parameters: OperationParameter[],
  pathParamOverrides: Record<string, string> = {},
): string {
  const pathParamByName = new Map<string, OperationParameter>();
  for (const param of parameters) {
    if (param.in === 'path') {
      pathParamByName.set(param.name, param);
    }
  }

  return pathTemplate.replace(/\{([^}]+)\}/g, (_match, paramName: string) => {
    const override = pathParamOverrides[paramName];
    if (override !== undefined) {
      return encodeURIComponent(override);
    }
    const paramDef = pathParamByName.get(paramName);
    const sentinel = resolveSentinelForSchema(paramDef?.schema);
    return encodeURIComponent(sentinel);
  });
}
