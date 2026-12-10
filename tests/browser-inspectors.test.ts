import { describe, expect, it } from 'vitest';
import { inspectBrowserSnapshot } from '../src/checks/browser/inspectors.js';
import type { BrowserPageSnapshot } from '../src/checks/browser/types.js';
import { REDACTED } from '../src/http/redactor.js';

describe('browser security snapshot inspectors', () => {
  it('flags missing CSP, report-only CSP, unsafe CSP directives, clickjacking, and missing nosniff', () => {
    const missingAll: BrowserPageSnapshot = {
      url: 'https://app.example.com/dashboard',
      routePath: '/dashboard',
      responseHeaders: {
        'content-security-policy-report-only': "default-src 'self'",
      },
      cookies: [],
      localStorage: [],
      sessionStorage: [],
    };

    const findings = inspectBrowserSnapshot(missingAll);
    const rules = new Set(findings.map((f) => f.ruleId));
    expect(rules.has('browser.csp-missing')).toBe(true);
    expect(rules.has('browser.clickjacking-unprotected')).toBe(true);
    expect(rules.has('browser.missing-nosniff')).toBe(true);
    expect(
      findings.find((f) => f.ruleId === 'browser.csp-missing')?.evidence.details?.reportOnlyPresent,
    ).toBe(true);

    const unsafeCsp: BrowserPageSnapshot = {
      url: 'https://app.example.com/dashboard',
      routePath: '/dashboard',
      responseHeaders: {
        'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      },
      cookies: [],
      localStorage: [],
      sessionStorage: [],
    };
    const unsafeFindings = inspectBrowserSnapshot(unsafeCsp);
    expect(unsafeFindings.map((f) => f.ruleId)).toEqual(['browser.csp-unsafe-directive']);
  });

  it('flags insecure session cookies without echoing raw values and ignores CSRF HttpOnly', () => {
    const rawCookieSecret = 'raw-session-secret-xyz987';
    const snapshot: BrowserPageSnapshot = {
      url: 'https://app.example.com/dashboard',
      routePath: '/dashboard',
      responseHeaders: {
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      },
      cookies: [
        {
          name: 'session_id',
          value: rawCookieSecret,
          httpOnly: false,
          secure: false,
          sameSite: 'None',
        },
        {
          name: 'csrf_token',
          value: 'csrf-val-123',
          httpOnly: false,
          secure: true,
          sameSite: 'Lax',
        },
      ],
      localStorage: [],
      sessionStorage: [],
    };

    const findings = inspectBrowserSnapshot(snapshot);
    const rules = new Set(findings.map((f) => f.ruleId));
    expect(rules.has('browser.cookie-missing-httponly')).toBe(true);
    expect(rules.has('browser.cookie-missing-secure')).toBe(true);
    expect(rules.has('browser.cookie-weak-samesite')).toBe(true);
    // csrf_token should NOT be flagged for missing HttpOnly
    expect(
      findings.some(
        (f) => f.ruleId === 'browser.cookie-missing-httponly' && f.subjectKey === 'cookie=csrf_token',
      ),
    ).toBe(false);

    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(rawCookieSecret);
    expect(serialized).toContain(REDACTED);
  });

  it('detects JWTs and auth tokens in web storage while ignoring benign UI preferences and redacting values', () => {
    const rawJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.rawsig123456';
    const snapshot: BrowserPageSnapshot = {
      url: 'https://app.example.com/dashboard',
      routePath: '/dashboard',
      responseHeaders: {
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      },
      cookies: [
        {
          name: 'session_id',
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        },
      ],
      localStorage: [
        { key: 'auth_token', value: rawJwt },
        { key: 'theme', value: 'dark' },
        { key: 'auth_modal_seen', value: 'true' },
      ],
      sessionStorage: [{ key: 'sidebar_collapsed', value: 'false' }],
    };

    const findings = inspectBrowserSnapshot(snapshot);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('browser.token-in-web-storage');
    expect(findings[0]?.severity).toBe('high');
    expect(findings[0]?.evidence.details?.value).toBe(REDACTED);
    expect(JSON.stringify(findings)).not.toContain(rawJwt);
  });

  it('passes cleanly on a hardened page snapshot', () => {
    const hardened: BrowserPageSnapshot = {
      url: 'https://app.example.com/dashboard',
      routePath: '/dashboard',
      responseHeaders: {
        'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      },
      cookies: [
        {
          name: 'session_id',
          httpOnly: true,
          secure: true,
          sameSite: 'Strict',
        },
      ],
      localStorage: [{ key: 'theme', value: 'dark' }],
      sessionStorage: [],
    };

    expect(inspectBrowserSnapshot(hardened)).toEqual([]);
  });
});
