import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadDomainContract } from '../src/config/loader.js';
import { discoverTargetSurface } from '../src/surface/openapi.js';
import {
  materializePath,
  SENTINEL_INTEGER,
  SENTINEL_STRING,
  SENTINEL_UUID,
} from '../src/surface/sentinels.js';

const tempDirs: string[] = [];

async function writeTempProject(
  openApiFilename: string,
  openApiContent: string,
  extraContractYaml = '',
): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sectest-oas-'));
  tempDirs.push(dir);
  await fs.writeFile(path.join(dir, openApiFilename), openApiContent, 'utf8');
  const contractPath = path.join(dir, 'sectest.yaml');
  await fs.writeFile(
    contractPath,
    `
target:
  name: demo-api
  openapi: ./${openApiFilename}
  baseUrl: https://api.example.com
${extraContractYaml}
`,
    'utf8',
  );
  return contractPath;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('discoverTargetSurface', () => {
  it('resolves OpenAPI 3.0 YAML with $ref parameters and security inheritance', async () => {
    const contractPath = await writeTempProject(
      'openapi.yaml',
      `
openapi: 3.0.3
info:
  title: Demo
  version: 1.0.0
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    apiKeyAuth:
      type: apiKey
      in: header
      name: X-Api-Key
  parameters:
    AccountId:
      name: accountId
      in: path
      required: true
      schema:
        type: string
        format: uuid
paths:
  /accounts/{accountId}/users:
    parameters:
      - $ref: '#/components/parameters/AccountId'
    get:
      operationId: listAccountUsers
      responses:
        '200':
          description: ok
  /health:
    get:
      operationId: getHealth
      security: []
      responses:
        '200':
          description: ok
  /internal/metrics:
    get:
      operationId: getMetrics
      security:
        - apiKeyAuth: []
      responses:
        '200':
          description: ok
`,
      `
publicRoutes:
  - method: GET
    path: /health
    reason: Load balancer liveness probe
`,
    );

    const contract = await loadDomainContract(contractPath);
    const surface = await discoverTargetSurface(contract);

    expect(surface.openApiVersion).toBe('3.0.3');
    expect(surface.operations).toHaveLength(3);

    const listUsers = surface.operations.find((o) => o.operationId === 'listAccountUsers')!;
    expect(listUsers.effectiveSecurity).toHaveLength(1);
    expect(listUsers.effectiveSecurity[0]?.[0]?.kind).toBe('http-bearer');
    expect(listUsers.resolvedPath).toBe(`/accounts/${SENTINEL_UUID}/users`);
    expect(listUsers.isDeclaredPublic).toBe(false);

    const health = surface.operations.find((o) => o.operationId === 'getHealth')!;
    expect(health.effectiveSecurity).toEqual([]);
    expect(health.isDeclaredPublic).toBe(true);
    expect(health.publicReason).toBe('Load balancer liveness probe');

    const metrics = surface.operations.find((o) => o.operationId === 'getMetrics')!;
    expect(metrics.effectiveSecurity[0]?.[0]).toMatchObject({
      kind: 'apiKey',
      in: 'header',
      paramName: 'X-Api-Key',
    });
  });

  it('parses OpenAPI 3.1 JSON and handles operations with no security declared', async () => {
    const spec = {
      openapi: '3.1.0',
      info: { title: 'Orders', version: '1.0.0' },
      paths: {
        '/orders/{orderId}': {
          get: {
            operationId: 'getOrder',
            parameters: [
              {
                name: 'orderId',
                in: 'path',
                required: true,
                schema: { type: 'integer' },
              },
            ],
            responses: { '200': { description: 'ok' } },
          },
        },
      },
    };

    const contractPath = await writeTempProject(
      'openapi.json',
      JSON.stringify(spec),
      `
pathParams:
  orderId: "42"
`,
    );

    const contract = await loadDomainContract(contractPath);
    const surface = await discoverTargetSurface(contract);

    expect(surface.openApiVersion).toBe('3.1.0');
    expect(surface.operations[0]?.effectiveSecurity).toEqual([]);
    expect(surface.operations[0]?.isDeclaredPublic).toBe(false);
    expect(surface.operations[0]?.resolvedPath).toBe('/orders/42');
  });
});

describe('materializePath', () => {
  it('substitutes deterministic sentinels and honors explicit overrides', () => {
    const path = materializePath(
      '/accounts/{accountId}/items/{itemId}/tags/{slug}',
      [
        { name: 'accountId', in: 'path', required: true, schema: { type: 'string', format: 'uuid' } },
        { name: 'itemId', in: 'path', required: true, schema: { type: 'integer' } },
        { name: 'slug', in: 'path', required: true, schema: { type: 'string' } },
      ],
      { slug: 'custom-tag' },
    );

    expect(path).toBe(`/accounts/${SENTINEL_UUID}/items/${SENTINEL_INTEGER}/tags/custom-tag`);

    const defaultSlug = materializePath('/tags/{slug}', [
      { name: 'slug', in: 'path', required: true, schema: { type: 'string' } },
    ]);
    expect(defaultSlug).toBe(`/tags/${SENTINEL_STRING}`);
  });
});
