import { interpolateEnvValues } from '../config/loader.js';
import type { PersonaConfig } from '../config/schema.js';
import { SectestError, type ResolvedCredentials } from '../engine/types.js';
import { redactText, redactUrl } from '../http/redactor.js';

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

const TLS_ERROR_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
]);

function extractErrorCode(err: unknown): string | undefined {
  if (!err || typeof err !== 'object') return undefined;
  const rec = err as { code?: unknown; cause?: unknown };
  if (typeof rec.code === 'string') return rec.code;
  if (rec.cause) return extractErrorCode(rec.cause);
  return undefined;
}

function requireEnv(
  varName: string,
  personaName: string,
  env: Record<string, string | undefined>,
): string {
  const val = env[varName];
  if (val === undefined || val === '') {
    throw new SectestError(
      `Persona "${personaName}" requires environment variable "${varName}", which is unset or empty`,
      'CREDENTIAL_ENV_MISSING',
      2,
    );
  }
  return val;
}

function resolveEndpointUrl(
  rawUrlTemplate: string,
  personaName: string,
  fieldName: string,
  env: Record<string, string | undefined>,
): string {
  const resolved = String(
    interpolateEnvValues(rawUrlTemplate, env, `personas.${personaName}.${fieldName}`, new Set()),
  ).trim();
  if (!resolved.startsWith('http://') && !resolved.startsWith('https://')) {
    throw new SectestError(
      `Persona "${personaName}" ${fieldName} must resolve to an http(s):// URL`,
      'CREDENTIAL_CONFIG_INVALID',
      2,
    );
  }
  return resolved;
}

export function extractDotPath(obj: unknown, dotPath: string): string | undefined {
  const segments = dotPath.split('.').filter(Boolean);
  if (segments.length === 0) return undefined;

  let current: unknown = obj;
  for (const segment of segments) {
    if (FORBIDDEN_PATH_SEGMENTS.has(segment)) {
      return undefined;
    }
    if (current === null || typeof current !== 'object') {
      return undefined;
    }
    const record = current as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(record, segment)) {
      return undefined;
    }
    current = record[segment];
  }

  return typeof current === 'string' && current.length > 0 ? current : undefined;
}

async function fetchJsonAuthEndpoint(
  personaName: string,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(url, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const code = extractErrorCode(err);
    const msg = err instanceof Error ? err.message : String(err);
    if (code && TLS_ERROR_CODES.has(code)) {
      throw new SectestError(
        `TLS certificate verification failed while authenticating persona "${personaName}" against ${redactUrl(url)} [${code}]`,
        'TLS_VERIFICATION_FAILED',
        2,
      );
    }
    throw new SectestError(
      `Authentication request failed for persona "${personaName}" against ${redactUrl(url)}: ${redactText(msg, 200)}`,
      'CREDENTIAL_RESOLUTION_FAILED',
      2,
    );
  }

  const rawBody = await res.text();
  if (res.status < 200 || res.status >= 300) {
    const safeExcerpt = rawBody ? redactText(rawBody, 160) : '<empty body>';
    throw new SectestError(
      `Authentication failed for persona "${personaName}" (${res.status} from ${redactUrl(url)}): ${safeExcerpt}`,
      'CREDENTIAL_RESOLUTION_FAILED',
      2,
    );
  }

  try {
    return JSON.parse(rawBody);
  } catch {
    throw new SectestError(
      `Authentication endpoint for persona "${personaName}" returned non-JSON payload`,
      'CREDENTIAL_RESOLUTION_FAILED',
      2,
    );
  }
}

export async function resolveBuiltInPersona(
  personaName: string,
  config: Exclude<PersonaConfig, { type: 'custom' }>,
  env: Record<string, string | undefined>,
  timeoutMs = 10_000,
): Promise<ResolvedCredentials> {
  switch (config.type) {
    case 'bearer-env': {
      const token = requireEnv(config.env, personaName, env);
      return {
        headers: {
          [config.headerName]: `${config.headerPrefix}${token}`,
        },
      };
    }

    case 'api-key-env': {
      const key = requireEnv(config.env, personaName, env);
      if (config.in === 'query') {
        return { query: { [config.name]: key } };
      }
      if (config.in === 'cookie') {
        return { headers: { Cookie: `${config.name}=${key}` } };
      }
      return { headers: { [config.name]: key } };
    }

    case 'basic-env': {
      const username = requireEnv(config.usernameEnv, personaName, env);
      const password = requireEnv(config.passwordEnv, personaName, env);
      const encoded = Buffer.from(`${username}:${password}`, 'utf8').toString('base64');
      return {
        headers: {
          Authorization: `Basic ${encoded}`,
        },
      };
    }

    case 'oauth2-client-credentials': {
      const tokenUrl = resolveEndpointUrl(config.tokenUrl, personaName, 'tokenUrl', env);
      const clientId = requireEnv(config.clientIdEnv, personaName, env);
      const clientSecret = requireEnv(config.clientSecretEnv, personaName, env);

      const form = new URLSearchParams();
      form.set('grant_type', 'client_credentials');
      form.set('client_id', clientId);
      form.set('client_secret', clientSecret);
      if (config.scope) form.set('scope', config.scope);
      if (config.audience) form.set('audience', config.audience);

      const payload = await fetchJsonAuthEndpoint(
        personaName,
        tokenUrl,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: form.toString(),
        },
        timeoutMs,
      );

      const token = extractDotPath(payload, 'access_token');
      if (!token) {
        throw new SectestError(
          `OAuth2 token response for persona "${personaName}" did not contain a non-empty "access_token" string`,
          'CREDENTIAL_RESOLUTION_FAILED',
          2,
        );
      }

      return {
        headers: {
          [config.headerName]: `${config.headerPrefix}${token}`,
        },
      };
    }

    case 'http-login': {
      const loginUrl = resolveEndpointUrl(config.url, personaName, 'url', env);
      const bodyPayload: Record<string, unknown> = { ...config.body };
      for (const [field, envName] of Object.entries(config.bodyEnv)) {
        bodyPayload[field] = requireEnv(envName, personaName, env);
      }

      const payload = await fetchJsonAuthEndpoint(
        personaName,
        loginUrl,
        {
          method: config.method,
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            ...config.headers,
          },
          body: JSON.stringify(bodyPayload),
        },
        timeoutMs,
      );

      const token = extractDotPath(payload, config.tokenPath);
      if (!token) {
        throw new SectestError(
          `HTTP login response for persona "${personaName}" did not contain a non-empty string at tokenPath "${config.tokenPath}"`,
          'CREDENTIAL_RESOLUTION_FAILED',
          2,
        );
      }

      return {
        headers: {
          [config.headerName]: `${config.headerPrefix}${token}`,
        },
      };
    }
  }
}
