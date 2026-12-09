import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';

describe('CLI entrypoint', () => {
  let server: http.Server;
  let baseUrl: string;
  let tempDir: string;
  let contractPath: string;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200);
        res.end('ok');
        return;
      }
      if (req.url === '/protected') {
        res.writeHead(401);
        res.end('{"error":"unauthorized"}');
        return;
      }
      if (req.url === '/broken') {
        res.writeHead(200);
        res.end('{"leaked":true}');
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-cli-'));
    await fs.writeFile(
      path.join(tempDir, 'openapi.yaml'),
      `
openapi: 3.0.3
info:
  title: CLI Test
  version: 1.0.0
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /health:
    get:
      security: []
      responses:
        '200':
          description: ok
  /protected:
    get:
      responses:
        '200':
          description: ok
`,
      'utf8',
    );

    contractPath = path.join(tempDir, 'sectest.yaml');
    await fs.writeFile(
      contractPath,
      `
target:
  name: cli-demo
  openapi: ./openapi.yaml
  baseUrl: \${DEMO_URL}
publicRoutes:
  - method: GET
    path: /health
    reason: Public health check
`,
      'utf8',
    );
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  it('validates a contract cleanly without sending HTTP traffic', async () => {
    const stdout: string[] = [];
    const stderr: string[] = [];
    const code = await runCli(['validate', '-c', contractPath], {
      stdout: (t) => stdout.push(t),
      stderr: (t) => stderr.push(t),
      env: { DEMO_URL: baseUrl },
    });

    expect(code).toBe(0);
    expect(stderr).toEqual([]);
    expect(stdout.join('\n')).toContain('Valid contract "cli-demo"');
  });

  it('writes SARIF output to file and exits 0 on hardened target', async () => {
    const outFile = path.join(tempDir, 'out', 'results.sarif');
    const stdout: string[] = [];
    const stderr: string[] = [];
    const code = await runCli(
      ['run', '-c', contractPath, '--stage', 'prod', '--format', 'sarif', '-o', outFile],
      {
        stdout: (t) => stdout.push(t),
        stderr: (t) => stderr.push(t),
        env: { DEMO_URL: baseUrl },
      },
    );

    expect(code).toBe(0);
    expect(stderr).toEqual([]);
    expect(stdout).toEqual([]);
    const content = JSON.parse(await fs.readFile(outFile, 'utf8')) as { version: string };
    expect(content.version).toBe('2.1.0');
  });

  it('exits 2 on invalid stage, unsupported format, or missing env var', async () => {
    const stderr1: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--stage', 'invalid'], {
        stdout: () => {},
        stderr: (t) => stderr1.push(t),
        env: { DEMO_URL: baseUrl },
      }),
    ).toBe(2);
    expect(stderr1.join('\n')).toContain('CLI_INVALID_OPTION');

    const stderr2: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath, '--format', 'csv'], {
        stdout: () => {},
        stderr: (t) => stderr2.push(t),
        env: { DEMO_URL: baseUrl },
      }),
    ).toBe(2);
    expect(stderr2.join('\n')).toContain('UNKNOWN_FORMAT');

    const stderr3: string[] = [];
    expect(
      await runCli(['run', '-c', contractPath], {
        stdout: () => {},
        stderr: (t) => stderr3.push(t),
        env: {},
      }),
    ).toBe(2);
    expect(stderr3.join('\n')).toContain('DEMO_URL');
  });
});
