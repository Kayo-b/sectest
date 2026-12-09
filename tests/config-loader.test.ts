import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadDomainContract } from '../src/config/loader.js';
import { SectestError } from '../src/engine/types.js';

const tempDirs: string[] = [];

async function writeTempContract(yamlContent: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-cfg-'));
  tempDirs.push(dir);
  const filePath = path.join(dir, 'sectest.yaml');
  await fs.writeFile(filePath, yamlContent, 'utf8');
  return filePath;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('loadDomainContract', () => {
  it('loads valid YAML, interpolates env vars, and defaults stage to prod', async () => {
    const file = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: \${TARGET_BASE_URL}
publicRoutes:
  - method: get
    path: /health
    reason: Liveness probe
`);

    const contract = await loadDomainContract(
      file,
      {},
      { TARGET_BASE_URL: 'https://api.example.com/' },
    );

    expect(contract.target.name).toBe('b2b-api');
    expect(contract.target.baseUrl).toBe('https://api.example.com');
    expect(contract.stage).toBe('prod');
    expect(contract.publicRoutes).toEqual([
      { method: 'GET', path: '/health', reason: 'Liveness probe' },
    ]);
    expect(contract.policy.failOn).toBe('high');
    expect(contract.resolvedOpenApiPath).toBe(
      path.resolve(path.dirname(file), './openapi.yaml'),
    );
  });

  it('fails fast with exit code 2 when referenced env var is missing', async () => {
    const file = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: \${UNSET_URL}
`);

    await expect(loadDomainContract(file, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_ENV_MISSING',
      exitCode: 2,
      message: expect.stringContaining('UNSET_URL'),
    });
  });

  it('fails fast with exit code 2 on invalid schema (bad stage or empty publicRoute reason)', async () => {
    const file = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
stage: staging
publicRoutes:
  - method: GET
    path: /health
    reason: ""
`);

    try {
      await loadDomainContract(file, {}, {});
      expect.unreachable('Should have rejected invalid contract');
    } catch (err) {
      expect(err).toBeInstanceOf(SectestError);
      expect((err as SectestError).exitCode).toBe(2);
      expect((err as SectestError).code).toBe('CONFIG_INVALID');
      expect((err as Error).message).toContain('stage');
    }
  });

  it('applies CLI stage override over YAML stage', async () => {
    const file = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
stage: test
`);

    const fromYaml = await loadDomainContract(file, {}, {});
    expect(fromYaml.stage).toBe('test');

    const overridden = await loadDomainContract(file, { stage: 'prod' }, {});
    expect(overridden.stage).toBe('prod');
  });
});
