import { describe, expect, it } from 'vitest';
import {
  browserSecurityCheck,
  createPlaywrightBrowserDriver,
  inspectPlaywrightPage,
  type BrowserDriver,
  type PlaywrightPageLike,
} from '../src/checks/browser/index.js';
import { createDefaultRegistry, executeEngineRun, PluginRegistry } from '../src/index.js';
import type { TargetSurface } from '../src/surface/types.js';
import { REDACTED } from '../src/http/redactor.js';

const sampleSurface: TargetSurface = {
  targetName: 'b2b-web',
  baseUrl: 'https://app.example.com',
  openApiPath: 'inline.yaml',
  openApiVersion: '3.0.3',
  securitySchemes: {},
  operations: [],
};

describe('Playwright adapter and browser active check', () => {
  it('inspectPlaywrightPage inspects a structural Playwright Page inline and returns fingerprinted redacted findings', async () => {
    const rawJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.secretpw12345';
    const mockPage: PlaywrightPageLike = {
      url: () => 'https://app.example.com/dashboard',
      context: () => ({
        async cookies() {
          return [
            {
              name: 'sid',
              value: 'raw-sid-cookie-secret',
              httpOnly: false,
              secure: true,
              sameSite: 'Lax',
            },
          ];
        },
      }),
      async evaluate<T>(): Promise<T> {
        return {
          localStorage: [{ key: 'access_token', value: rawJwt }],
          sessionStorage: [],
        } as unknown as T;
      },
    };

    const findings = await inspectPlaywrightPage(mockPage, {
      responseHeaders: {
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      },
    });

    expect(findings.map((f) => f.ruleId).sort()).toEqual([
      'browser.cookie-missing-httponly',
      'browser.token-in-web-storage',
    ]);
    for (const f of findings) {
      expect(f.fingerprint).toHaveLength(16);
      expect(f.status).toBe('active');
    }
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(rawJwt);
    expect(serialized).not.toContain('raw-sid-cookie-secret');
    expect(serialized).toContain(REDACTED);
  });

  it('throws BROWSER_DRIVER_MISSING (exit 2) when optional playwright module cannot be imported', async () => {
    const driver = createPlaywrightBrowserDriver(async () => {
      throw new Error("Cannot find package 'playwright'");
    });

    await expect(
      driver.capture({
        baseUrl: 'https://app.example.com',
        routes: ['/dashboard'],
        timeoutMs: 5000,
      }),
    ).rejects.toMatchObject({
      code: 'BROWSER_DRIVER_MISSING',
      exitCode: 2,
      message: expect.stringContaining('playwright'),
    });
  });

  it('hard-blocks browser layer on prod, requires browser.routes when explicitly requested, and aggregates multi-route findings', async () => {
    let calls = 0;
    const mockDriver: BrowserDriver = {
      async capture(req) {
        calls += 1;
        return req.routes.map((routePath) => ({
          url: `${req.baseUrl}${routePath}`,
          routePath,
          responseHeaders: {},
          cookies: [],
          localStorage: [],
          sessionStorage: [],
        }));
      },
    };

    // Prod hard block
    await expect(
      executeEngineRun({
        surface: sampleSurface,
        stage: 'prod',
        registry: createDefaultRegistry(),
        requestedLayers: ['browser'],
        browser: {
          routes: ['/dashboard'],
          sessionCookiePatterns: [],
          timeoutMs: 10_000,
        },
        browserDriver: mockDriver,
      }),
    ).rejects.toMatchObject({
      code: 'STAGE_CHECK_NOT_ALLOWED',
      exitCode: 2,
    });
    expect(calls).toBe(0);

    // Explicit --layers browser with no routes fails fast
    await expect(
      executeEngineRun({
        surface: sampleSurface,
        stage: 'test',
        registry: createDefaultRegistry(),
        requestedLayers: ['browser'],
        browserDriver: mockDriver,
      }),
    ).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });

    // Opt-in quiet when not configured
    const regOnlyBrowser = new PluginRegistry().registerCheck(browserSecurityCheck);
    await executeEngineRun({
      surface: sampleSurface,
      stage: 'test',
      registry: regOnlyBrowser,
      browserDriver: mockDriver,
    });
    expect(calls).toBe(0);

    // Multi-route run in test stage
    const res = await executeEngineRun({
      surface: sampleSurface,
      stage: 'test',
      registry: createDefaultRegistry(),
      requestedLayers: ['browser'],
      browser: {
        baseUrl: 'https://app.example.com',
        routes: ['/login', '/dashboard'],
        sessionCookiePatterns: [],
        timeoutMs: 10_000,
      },
      browserDriver: mockDriver,
    });
    expect(calls).toBe(1);
    expect(res.rawFindings.some((f) => f.operation.path === '/login')).toBe(true);
    expect(res.rawFindings.some((f) => f.operation.path === '/dashboard')).toBe(true);
  });
});
