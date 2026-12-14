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

  it('extracts parameter maxLength and JSON requestBody object properties (with allOf) in sorted order', async () => {
    const contractPath = await writeTempProject(
      'openapi-body.yaml',
      `
openapi: 3.0.3
info:
  title: Notes
  version: 1.0.0
components:
  schemas:
    BaseNote:
      type: object
      required: [title]
      properties:
        title:
          type: string
          maxLength: 50
paths:
  /notes:
    get:
      operationId: searchNotes
      parameters:
        - name: q
          in: query
          schema:
            type: string
            maxLength: 100
      responses:
        '200':
          description: ok
    post:
      operationId: createNote
      requestBody:
        required: true
        content:
          application/json:
            schema:
              allOf:
                - $ref: '#/components/schemas/BaseNote'
                - type: object
                  properties:
                    comment:
                      type: string
                    priority:
                      type: integer
      responses:
        '201':
          description: created
`,
    );

    const contract = await loadDomainContract(contractPath);
    const surface = await discoverTargetSurface(contract);

    const search = surface.operations.find((o) => o.operationId === 'searchNotes')!;
    expect(search.parameters[0]?.schema?.maxLength).toBe(100);

    const create = surface.operations.find((o) => o.operationId === 'createNote')!;
    expect(create.requestBody?.required).toBe(true);
    expect(create.requestBody?.properties.map((p) => p.name)).toEqual([
      'comment',
      'priority',
      'title',
    ]);
    expect(create.requestBody?.properties.find((p) => p.name === 'title')).toMatchObject({
      required: true,
      schema: { type: 'string', maxLength: 50 },
    });
  });

  it('applies declaredAuth to unsecured ops, enforces segment boundaries, lets spec win with redundant warning, and rejects zero-match or publicRoutes overlap', async () => {
    const specYaml = `
openapi: 3.0.3
info:
  title: Gateway API
  version: 1.0.0
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /health:
    get:
      operationId: getHealth
      responses:
        '200':
          description: ok
  /business-profiles:
    get:
      operationId: listProfiles
      responses:
        '200':
          description: ok
  /v1/admin/users:
    get:
      operationId: listAdminUsers
      responses:
        '200':
          description: ok
  /v1/admin-public:
    get:
      operationId: getAdminPublic
      responses:
        '200':
          description: ok
  /v1/secured:
    get:
      operationId: getSecured
      security:
        - bearerAuth: []
      responses:
        '200':
          description: ok
`;

    const validPath = await writeTempProject(
      'openapi.yaml',
      specYaml,
      `
publicRoutes:
  - method: GET
    path: /health
    reason: Health probe
declaredAuth:
  - operationId: listProfiles
    scheme: api-key
    header: x-api-key
    reason: Gateway requires x-api-key
  - pathPrefix: /v1/admin
    scheme: basic
    reason: Reverse proxy enforces basic auth
  - method: GET
    path: /v1/secured
    scheme: api-key
    header: x-api-key
    reason: Redundant with spec bearerAuth
`,
    );

    const validContract = await loadDomainContract(validPath);
    const surface = await discoverTargetSurface(validContract);

    const profiles = surface.operations.find((o) => o.operationId === 'listProfiles')!;
    expect(profiles.effectiveAuth.source).toBe('contract');
    expect(profiles.effectiveAuth.schemes).toEqual([
      expect.objectContaining({ kind: 'apiKey', in: 'header', paramName: 'x-api-key' }),
    ]);

    const adminUsers = surface.operations.find((o) => o.operationId === 'listAdminUsers')!;
    expect(adminUsers.effectiveAuth.source).toBe('contract');
    expect(adminUsers.effectiveAuth.schemes[0]?.kind).toBe('http-basic');

    // Segment boundary: /v1/admin must not match /v1/admin-public
    const adminPublic = surface.operations.find((o) => o.operationId === 'getAdminPublic')!;
    expect(adminPublic.effectiveAuth.source).toBe('spec');
    expect(adminPublic.effectiveAuth.schemes).toEqual([]);

    // Spec wins when OpenAPI declares security; redundant warning recorded
    const secured = surface.operations.find((o) => o.operationId === 'getSecured')!;
    expect(secured.effectiveAuth.source).toBe('spec');
    expect(secured.effectiveAuth.schemes[0]?.kind).toBe('http-bearer');
    expect(surface.warnings).toHaveLength(1);
    expect(surface.warnings?.[0]).toMatchObject({
      code: 'DECLARED_AUTH_REDUNDANT',
      message: expect.stringContaining('redundant'),
    });

    // Zero-match entry rejected with exit code 2
    const zeroMatchPath = await writeTempProject(
      'openapi.yaml',
      specYaml,
      `
declaredAuth:
  - method: GET
    path: /gone
    scheme: bearer
    reason: Stale route
`,
    );
    const zeroMatchContract = await loadDomainContract(zeroMatchPath);
    await expect(discoverTargetSurface(zeroMatchContract)).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringContaining('GET /gone'),
    });

    // operationId overlapping publicRoutes rejected with exit code 2
    const opOverlapPath = await writeTempProject(
      'openapi.yaml',
      specYaml,
      `
publicRoutes:
  - method: GET
    path: /health
    reason: Health probe
declaredAuth:
  - operationId: getHealth
    scheme: bearer
    reason: Conflicts via operationId
`,
    );
    const opOverlapContract = await loadDomainContract(opOverlapPath);
    await expect(discoverTargetSurface(opOverlapContract)).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringMatching(/operationId=getHealth[\s\S]*GET \/health/),
    });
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
