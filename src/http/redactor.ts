export const REDACTED = '[REDACTED]';

const SENSITIVE_HEADER_EXACT = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
]);

const SENSITIVE_NAME_PATTERN =
  /(token|secret|key|auth|password|passwd|credential|session|cookie|jwt)/i;

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi,
];

export function isSensitiveHeaderName(name: string): boolean {
  const lower = name.toLowerCase();
  return SENSITIVE_HEADER_EXACT.has(lower) || SENSITIVE_NAME_PATTERN.test(lower);
}

export function redactText(text: string, maxLength = 300): string {
  let sanitized = text;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    sanitized = sanitized.replace(pattern, (_match, scheme?: unknown) => {
      if (
        typeof scheme === 'string' &&
        (scheme.toLowerCase() === 'bearer' || scheme.toLowerCase() === 'basic')
      ) {
        return `${scheme} ${REDACTED}`;
      }
      return REDACTED;
    });
  }

  if (sanitized.length > maxLength) {
    return `${sanitized.slice(0, maxLength)}...[truncated]`;
  }
  return sanitized;
}

export function redactHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (isSensitiveHeaderName(key)) {
      result[key] = REDACTED;
    } else {
      result[key] = redactText(value, 500);
    }
  }
  return result;
}

export function redactUrl(rawUrl: string, maxLength = 500): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) {
      parsed.password = REDACTED;
    }
    if (parsed.username) {
      parsed.username = REDACTED;
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_NAME_PATTERN.test(key)) {
        parsed.searchParams.set(key, REDACTED);
      }
    }
    const serialized = parsed.toString();
    return serialized.length > maxLength
      ? `${serialized.slice(0, maxLength)}...[truncated]`
      : serialized;
  } catch {
    return redactText(rawUrl, maxLength);
  }
}
