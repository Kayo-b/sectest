import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import { TOOL_VERSION } from '../src/index.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const examplesDir = path.join(repoRoot, 'examples');
const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('CLI version, init scaffold, package whitelist, and example contracts', () => {
  it('reports package.json version via --version and exits 0', async () => {
    const pkg = JSON.parse(
      await fs.readFile(path.join(repoRoot, 'package.json'), 'utf8'),
    ) as { version: string };
    expect(TOOL_VERSION).toBe(pkg.version);

    const out: string[] = [];
    const code = await runCli(['--version'], {
      stdout: (t) => out.push(t),
      stderr: () => {},
    });
    expect(code).toBe(0);
    expect(out.join('\n').trim()).toBe(pkg.version);
  });

  it('scaffolds sectest.yaml and .env.example in an empty directory, refuses overwrite without --force, and keeps credentials value-free', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-init-'));
    tempDirs.push(dir);

    const out: string[] = [];
    const code = await runCli(['init'], {
      cwd: dir,
      stdout: (t) => out.push(t),
      stderr: () => {},
    });
    expect(code).toBe(0);

    const contractFile = path.join(dir, 'sectest.yaml');
    const envExampleFile = path.join(dir, '.env.example');
    const [contractText, envExampleText] = await Promise.all([
      fs.readFile(contractFile, 'utf8'),
      fs.readFile(envExampleFile, 'utf8'),
    ]);

    expect(contractText).toContain('stage: test');
    expect(contractText).toContain('SECTEST_PRIMARY_TOKEN');
    // Every variable assignment in .env.example must have an empty value
    const envLines = envExampleText
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
    expect(envLines.length).toBeGreaterThan(0);
    for (const line of envLines) {
      expect(line).toMatch(/^[A-Z0-9_]+=$/);
    }

    // Scaffold validates cleanly once openapi.yaml exists
    await fs.writeFile(
      path.join(dir, 'openapi.yaml'),
      `
openapi: 3.0.3
info:
  title: Example API
  version: 1.0.0
paths:
  /health:
    get:
      operationId: getHealth
      responses:
        '200':
          description: ok
`,
      'utf8',
    );
    const validateOut: string[] = [];
    const validateCode = await runCli(['validate', '-c', contractFile], {
      cwd: dir,
      stdout: (t) => validateOut.push(t),
      stderr: () => {},
      env: {},
    });
    expect(validateCode).toBe(0);
    expect(validateOut.join('\n')).toContain('Valid contract "example-api"');

    // Existing file without --force exits 2 and leaves file unchanged
    await fs.writeFile(contractFile, '# custom-sentinel-content\n', 'utf8');
    const errOut: string[] = [];
    const refuseCode = await runCli(['init'], {
      cwd: dir,
      stdout: () => {},
      stderr: (t) => errOut.push(t),
    });
    expect(refuseCode).toBe(2);
    expect(errOut.join('\n')).toContain('INIT_FILE_EXISTS');
    expect(await fs.readFile(contractFile, 'utf8')).toBe('# custom-sentinel-content\n');

    // --force overwrites existing files and exits 0
    const forceCode = await runCli(['init', '--force'], {
      cwd: dir,
      stdout: () => {},
      stderr: () => {},
    });
    expect(forceCode).toBe(0);
    expect(await fs.readFile(contractFile, 'utf8')).toContain('stage: test');
  });

  it('validates every example contract under examples/ and names any failing file', async () => {
    const entries = await fs.readdir(examplesDir, { withFileTypes: true });
    const contractFiles: string[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const candidate = path.join(examplesDir, entry.name, 'sectest.yaml');
      try {
        await fs.access(candidate);
        contractFiles.push(candidate);
      } catch {
        // Ignore directories without sectest.yaml
      }
    }

    expect(contractFiles.length).toBeGreaterThanOrEqual(2);
    expect(contractFiles.some((f) => f.includes('api-key-gateway'))).toBe(true);
    expect(contractFiles.some((f) => f.includes('bearer-authz-matrix'))).toBe(true);

    for (const contractFile of contractFiles) {
      const stdout: string[] = [];
      const stderr: string[] = [];
      const code = await runCli(['validate', '-c', contractFile], {
        stdout: (t) => stdout.push(t),
        stderr: (t) => stderr.push(t),
        env: {},
      });
      expect(
        code,
        `Example contract failed validation: ${contractFile}\n${stderr.join('\n')}`,
      ).toBe(0);
    }
  });

  it('includes only dist/, README.md, examples/, and package.json in npm pack --dry-run', async () => {
    const { stdout } = await execFileAsync(
      'npm',
      ['pack', '--dry-run', '--json', '--ignore-scripts'],
      { cwd: repoRoot },
    );
    const parsed = JSON.parse(stdout) as Array<{ files: Array<{ path: string }> }>;
    const filePaths = parsed[0]?.files.map((f) => f.path) ?? [];

    expect(filePaths.length).toBeGreaterThan(0);
    expect(filePaths.some((p) => p.startsWith('dist/'))).toBe(true);
    expect(filePaths).toContain('README.md');
    expect(filePaths.some((p) => p.startsWith('examples/'))).toBe(true);

    for (const filePath of filePaths) {
      const allowed =
        filePath === 'package.json' ||
        filePath === 'README.md' ||
        filePath.startsWith('dist/') ||
        filePath.startsWith('examples/');
      expect(allowed, `Unexpected packaged file: ${filePath}`).toBe(true);
      expect(filePath).not.toMatch(/^tests\//);
      expect(filePath).not.toMatch(/^openspec\//);
      expect(filePath).not.toMatch(/^node_modules\//);
      expect(path.basename(filePath)).not.toMatch(/^\.env/);
    }
  });
});
