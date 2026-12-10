import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import type { BrowserDriver } from '../src/checks/browser/types.js';
import type { RunReport } from '../src/engine/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sampleOpenApiPath = path.resolve(__dirname, 'fixtures/sample-openapi.yaml');

describe('E2E Layer 6 browser security pack via CLI', () => {
  let webServer: http.Server;
  let webBaseUrl: string;
  let mode: 'vulnerable' | 'hardened' = 'vulnerable';
  let tempDir: string;

  beforeAll(async () => {
    webServer = http.createServer((req, res) => {
      if (mode === 'hardened') {
        res.writeHead(200, {
          'Content-Type': 'text/html',
          'Content-Security-Policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
        });
        res.end('<html><body>Hardened UI</body></html>');
        return;
      }

      // Vulnerable web document: missing CSP, missing clickjacking/nosniff
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Vulnerable UI</body></html>');
    });

    await new Promise<void>((resolve) => webServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = webServer.address() as AddressInfo;
    webBaseUrl = `http://127.0.0.1:${addr.port}`;
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-e2e-browser-'));
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => webServer.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  function createFetchBackedDriver(simulatedHttps = true): BrowserDriver {
    return {
      async capture(req) {
        const snapshots = [];
        for (const routePath of req.routes) {
          const res = await fetch(`${webBaseUrl}${routePath}`);
          const headers: Record<string, string> = {};
          res.headers.forEach((v, k) => {
            headers[k.toLowerCase()] = v;
          });

          snapshots.push({
            url: simulatedHttps
              ? `https://app.example.com${routePath}`
              : `${webBaseUrl}${routePath}`,
            routePath,
            responseHeaders: headers,
            cookies:
              mode === 'vulnerable'
                ? [
                    {
                      name: 'session_id',
                      value: 'raw-browser-cookie-secret-999',
                      httpOnly: false,
                      secure: false,
                      sameSite: 'None',
                    },
                  ]
                : [
                    {
                      name: 'session_id',
                      value: 'hardened-cookie-val',
                      httpOnly: true,
                      secure: true,
                      sameSite: 'Strict',
                    },
                  ],
            localStorage:
              mode === 'vulnerable'
                ? [
                    {
                      key: 'access_token',
                      value: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.browserjwtsecret',
                    },
                  ]
                : [{ key: 'theme', value: 'dark' }],
            sessionStorage: [],
          });
        }
        return snapshots;
      },
    };
  }

  it('catches CSP, clickjacking, insecure cookie, and web-storage JWT leaks across all 4 formats without leaking secrets', async () => {
    mode = 'vulnerable';
    const contractPath = path.join(tempDir, 'browser-vuln.yaml');
    await fs.writeFile(
      contractPath,
      `
target:
  name: b2b-web-ui
  openapi: ${sampleOpenApiPath}
  baseUrl: https://api.example.com
stage: test
browser:
  baseUrl: https://app.example.com
  routes:
    - /dashboard
`,
      'utf8',
    );

    const driver = createFetchBackedDriver(true);
    const jsonOut = path.join(tempDir, 'browser.json');
    const junitOut = path.join(tempDir, 'browser.xml');
    const sarifOut = path.join(tempDir, 'browser.sarif');

    const cliLines: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'test', '--layers', 'browser'], {
        stdout: (t) => cliLines.push(t),
        stderr: () => {},
        browserDriver: driver,
      }),
    ).toBe(1);

    for (const [fmt, out] of [
      ['json', jsonOut],
      ['junit', junitOut],
      ['sarif', sarifOut],
    ] as const) {
      expect(
        await runCli(
          ['run', '-c', contractPath, '--stage', 'test', '--layers', 'browser', '--format', fmt, '-o', out],
          { stdout: () => {}, stderr: () => {}, browserDriver: driver },
        ),
      ).toBe(1);
    }

    const [jsonText, junitText, sarifText] = await Promise.all([
      fs.readFile(jsonOut, 'utf8'),
      fs.readFile(junitOut, 'utf8'),
      fs.readFile(sarifOut, 'utf8'),
    ]);
    const cliText = cliLines.join('\n');

    const report = JSON.parse(jsonText) as RunReport;
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has('browser.csp-missing')).toBe(true);
    expect(ruleIds.has('browser.clickjacking-unprotected')).toBe(true);
    expect(ruleIds.has('browser.missing-nosniff')).toBe(true);
    expect(ruleIds.has('browser.cookie-missing-httponly')).toBe(true);
    expect(ruleIds.has('browser.cookie-missing-secure')).toBe(true);
    expect(ruleIds.has('browser.cookie-weak-samesite')).toBe(true);
    expect(ruleIds.has('browser.token-in-web-storage')).toBe(true);

    for (const text of [cliText, jsonText, junitText, sarifText]) {
      expect(text).not.toContain('raw-browser-cookie-secret-999');
      expect(text).not.toContain('browserjwtsecret');
    }
  });

  it('passes with exit 0 on hardened web UI and exits 2 on --stage prod --layers browser', async () => {
    mode = 'hardened';
    const contractPath = path.join(tempDir, 'browser-hardened.yaml');
    await fs.writeFile(
      contractPath,
      `
target:
  name: b2b-web-ui
  openapi: ${sampleOpenApiPath}
  baseUrl: https://api.example.com
stage: test
browser:
  baseUrl: https://app.example.com
  routes:
    - /dashboard
`,
      'utf8',
    );

    const driver = createFetchBackedDriver(true);
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'test', '--layers', 'browser'], {
        stdout: () => {},
        stderr: () => {},
        browserDriver: driver,
      }),
    ).toBe(0);

    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'prod', '--layers', 'browser'], {
        stdout: () => {},
        stderr: () => {},
        browserDriver: driver,
      }),
    ).toBe(2);
  });
});
