import type { RawFinding } from '../../engine/types.js';
import { REDACTED, redactHeaders, redactUrl } from '../../http/redactor.js';
import type {
  BrowserInspectOptions,
  BrowserPageSnapshot,
  WebStorageEntry,
} from './types.js';

const DEFAULT_SESSION_COOKIE_PATTERN =
  /(session|sid|auth|token|jwt|access|refresh|id_token|connect\.sid|jsessionid|phpsessid)/i;
const CSRF_COOKIE_PATTERN = /(csrf|xsrf)/i;

const JWT_VALUE_PATTERN =
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/;
const BEARER_VALUE_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/i;
const SENSITIVE_STORAGE_KEY_PATTERN =
  /(token|jwt|auth|secret|api[_-]?key|session[_-]?id|access[_-]?token|refresh[_-]?token|id[_-]?token)/i;
const TRIVIAL_VALUES = new Set(['true', 'false', '0', '1', 'null', 'undefined']);

function normalizeHeaders(headers: Record<string, string>): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    normalized[k.toLowerCase()] = v;
  }
  return normalized;
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawPart of csp.split(';')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0]?.toLowerCase();
    if (!name) continue;
    directives.set(name, tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return directives;
}

export function inspectCspAndHeaders(snapshot: BrowserPageSnapshot): RawFinding[] {
  const findings: RawFinding[] = [];
  const headers = normalizeHeaders(snapshot.responseHeaders);
  const safeUrl = redactUrl(snapshot.url);
  const redactedHeaders = redactHeaders(headers);

  const csp = headers['content-security-policy']?.trim();
  const cspReportOnly = headers['content-security-policy-report-only']?.trim();
  const directives = csp ? parseCspDirectives(csp) : new Map<string, string[]>();

  if (!csp) {
    findings.push({
      ruleId: 'browser.csp-missing',
      layer: 'browser',
      severity: 'medium',
      operation: { method: 'GET', path: snapshot.routePath },
      message: cspReportOnly
        ? `Page ${snapshot.routePath} sets only Content-Security-Policy-Report-Only (no enforcing Content-Security-Policy header)`
        : `Page ${snapshot.routePath} is missing a Content-Security-Policy header`,
      remediation:
        "Serve an enforcing Content-Security-Policy header restricting script-src and default-src to trusted origins (e.g., default-src 'self').",
      evidence: {
        request: { method: 'GET', url: safeUrl, headers: {} },
        response: { status: 200, statusText: 'OK', headers: redactedHeaders },
        details: {
          reportOnlyPresent: Boolean(cspReportOnly),
        },
      },
      tags: ['test-only', 'browser', 'csp', 'cwe-693'],
    });
  } else {
    const scriptDirectiveName = directives.has('script-src') ? 'script-src' : 'default-src';
    const scriptTokens = directives.get(scriptDirectiveName) ?? [];
    const unsafeTokens = scriptTokens.filter(
      (t) => t === "'unsafe-inline'" || t === "'unsafe-eval'" || t === '*',
    );
    if (unsafeTokens.length > 0) {
      findings.push({
        ruleId: 'browser.csp-unsafe-directive',
        layer: 'browser',
        severity: 'medium',
        operation: { method: 'GET', path: snapshot.routePath },
        subjectKey: `directive=${scriptDirectiveName}`,
        message: `Page ${snapshot.routePath} CSP ${scriptDirectiveName} allows unsafe source(s): ${unsafeTokens.join(', ')}`,
        remediation:
          "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' from CSP script-src/default-src; use nonces or hashes for legitimate inline scripts.",
        evidence: {
          request: { method: 'GET', url: safeUrl, headers: {} },
          response: { status: 200, statusText: 'OK', headers: redactedHeaders },
          details: {
            directive: scriptDirectiveName,
            unsafeSources: unsafeTokens.join(', '),
          },
        },
        tags: ['test-only', 'browser', 'csp', 'cwe-693'],
      });
    }
  }

  const xfo = headers['x-frame-options']?.trim().toUpperCase();
  const hasValidXfo = xfo === 'DENY' || xfo === 'SAMEORIGIN';
  const hasFrameAncestors = directives.has('frame-ancestors');

  if (!hasValidXfo && !hasFrameAncestors) {
    findings.push({
      ruleId: 'browser.clickjacking-unprotected',
      layer: 'browser',
      severity: 'medium',
      operation: { method: 'GET', path: snapshot.routePath },
      message: `Page ${snapshot.routePath} lacks clickjacking protection (missing both X-Frame-Options DENY/SAMEORIGIN and CSP frame-ancestors)`,
      remediation:
        "Add CSP frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY on HTML document responses.",
      evidence: {
        request: { method: 'GET', url: safeUrl, headers: {} },
        response: { status: 200, statusText: 'OK', headers: redactedHeaders },
      },
      tags: ['test-only', 'browser', 'clickjacking', 'cwe-1021'],
    });
  }

  const nosniff = headers['x-content-type-options']?.trim().toLowerCase();
  if (nosniff !== 'nosniff') {
    findings.push({
      ruleId: 'browser.missing-nosniff',
      layer: 'browser',
      severity: 'low',
      operation: { method: 'GET', path: snapshot.routePath },
      message: `Page ${snapshot.routePath} is missing X-Content-Type-Options: nosniff`,
      remediation: 'Set X-Content-Type-Options: nosniff on all web document and asset responses.',
      evidence: {
        request: { method: 'GET', url: safeUrl, headers: {} },
        response: { status: 200, statusText: 'OK', headers: redactedHeaders },
      },
      tags: ['test-only', 'browser', 'headers', 'cwe-693'],
    });
  }

  return findings;
}

function matchesSessionCookie(name: string, customPatterns: RegExp[]): boolean {
  if (DEFAULT_SESSION_COOKIE_PATTERN.test(name)) {
    return true;
  }
  return customPatterns.some((re) => re.test(name));
}

export function inspectCookies(
  snapshot: BrowserPageSnapshot,
  options: BrowserInspectOptions = {},
): RawFinding[] {
  const findings: RawFinding[] = [];
  const safeUrl = redactUrl(snapshot.url);
  const isHttps = snapshot.url.toLowerCase().startsWith('https://');
  const customRegexes = (options.sessionCookiePatterns ?? []).map((p) => new RegExp(p, 'i'));

  for (const cookie of snapshot.cookies) {
    const isSessionLike = matchesSessionCookie(cookie.name, customRegexes);
    const sameSiteLower = cookie.sameSite?.toLowerCase();

    if (sameSiteLower === 'none' && !cookie.secure) {
      findings.push({
        ruleId: 'browser.cookie-weak-samesite',
        layer: 'browser',
        severity: 'medium',
        operation: { method: 'GET', path: snapshot.routePath },
        subjectKey: `cookie=${cookie.name}`,
        message: `Cookie "${cookie.name}" on ${snapshot.routePath} sets SameSite=None without the Secure attribute`,
        remediation:
          'Always set Secure alongside SameSite=None, or switch to SameSite=Lax/Strict for session cookies.',
        evidence: {
          request: { method: 'GET', url: safeUrl, headers: {} },
          details: {
            cookieName: cookie.name,
            cookieValue: REDACTED,
            sameSite: cookie.sameSite ?? '',
            secure: cookie.secure,
          },
        },
        tags: ['test-only', 'browser', 'cookies', 'cwe-1275'],
      });
    }

    if (!isSessionLike) {
      continue;
    }

    if (!cookie.httpOnly && !CSRF_COOKIE_PATTERN.test(cookie.name)) {
      findings.push({
        ruleId: 'browser.cookie-missing-httponly',
        layer: 'browser',
        severity: 'high',
        operation: { method: 'GET', path: snapshot.routePath },
        subjectKey: `cookie=${cookie.name}`,
        message: `Session/auth cookie "${cookie.name}" on ${snapshot.routePath} is missing the HttpOnly attribute`,
        remediation:
          'Mark session and authentication cookies HttpOnly so client-side scripts cannot read them via document.cookie.',
        evidence: {
          request: { method: 'GET', url: safeUrl, headers: {} },
          details: {
            cookieName: cookie.name,
            cookieValue: REDACTED,
            httpOnly: false,
          },
        },
        tags: ['test-only', 'browser', 'cookies', 'cwe-1004'],
      });
    }

    if (isHttps && !cookie.secure) {
      findings.push({
        ruleId: 'browser.cookie-missing-secure',
        layer: 'browser',
        severity: 'high',
        operation: { method: 'GET', path: snapshot.routePath },
        subjectKey: `cookie=${cookie.name}`,
        message: `Session/auth cookie "${cookie.name}" on HTTPS page ${snapshot.routePath} is missing the Secure attribute`,
        remediation:
          'Set the Secure attribute on all session and authentication cookies served over HTTPS.',
        evidence: {
          request: { method: 'GET', url: safeUrl, headers: {} },
          details: {
            cookieName: cookie.name,
            cookieValue: REDACTED,
            secure: false,
          },
        },
        tags: ['test-only', 'browser', 'cookies', 'cwe-614'],
      });
    }
  }

  return findings;
}

function classifyStorageEntry(entry: WebStorageEntry): string | undefined {
  const trimmedVal = entry.value.trim();
  if (!trimmedVal) return undefined;
  if (JWT_VALUE_PATTERN.test(trimmedVal)) return 'jwt';
  if (BEARER_VALUE_PATTERN.test(trimmedVal)) return 'bearer-token';
  if (
    SENSITIVE_STORAGE_KEY_PATTERN.test(entry.key) &&
    trimmedVal.length >= 8 &&
    !TRIVIAL_VALUES.has(trimmedVal.toLowerCase())
  ) {
    return 'sensitive-auth-key';
  }
  return undefined;
}

export function inspectWebStorage(snapshot: BrowserPageSnapshot): RawFinding[] {
  const findings: RawFinding[] = [];
  const safeUrl = redactUrl(snapshot.url);

  const buckets: Array<{ storage: 'localStorage' | 'sessionStorage'; entries: WebStorageEntry[] }> = [
    { storage: 'localStorage', entries: snapshot.localStorage },
    { storage: 'sessionStorage', entries: snapshot.sessionStorage },
  ];

  for (const bucket of buckets) {
    for (const entry of bucket.entries) {
      const reason = classifyStorageEntry(entry);
      if (!reason) continue;

      findings.push({
        ruleId: 'browser.token-in-web-storage',
        layer: 'browser',
        severity: 'high',
        operation: { method: 'GET', path: snapshot.routePath },
        subjectKey: `storage=${bucket.storage}|key=${entry.key}`,
        message: `Sensitive token/auth value (${reason}) stored in ${bucket.storage} under key "${entry.key}" on ${snapshot.routePath}`,
        remediation:
          'Store authentication sessions in HttpOnly, Secure, SameSite cookies rather than localStorage or sessionStorage to reduce XSS token theft.',
        evidence: {
          request: { method: 'GET', url: safeUrl, headers: {} },
          details: {
            storage: bucket.storage,
            key: entry.key,
            value: REDACTED,
            reason,
          },
        },
        tags: ['test-only', 'browser', 'storage', 'cwe-922'],
      });
    }
  }

  return findings;
}

export function inspectBrowserSnapshot(
  snapshot: BrowserPageSnapshot,
  options: BrowserInspectOptions = {},
): RawFinding[] {
  return [
    ...inspectCspAndHeaders(snapshot),
    ...inspectCookies(snapshot, options),
    ...inspectWebStorage(snapshot),
  ];
}
