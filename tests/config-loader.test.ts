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

  it('validates personas and authz rules without requiring persona env vars at load time', async () => {
    const file = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
personas:
  tenantA_admin:
    type: bearer-env
    env: TENANT_A_ADMIN_TOKEN
    tenant: tenantA
    role: admin
  tenantB_oauth:
    type: oauth2-client-credentials
    tokenUrl: \${OAUTH_TOKEN_URL}
    clientIdEnv: CLIENT_ID
    clientSecretEnv: CLIENT_SECRET
authz:
  tenants:
    tenantA:
      params:
        accountId: "11111111-1111-4111-8111-111111111111"
      forbiddenLeakMarkers:
        - "alice@tenant-a.example"
  rules:
    - operationId: listAccountUsers
      targetTenant: tenantA
      allow: [tenantA_admin]
      deny:
        - persona: tenantB_oauth
          classification: cross-tenant
`);

    // Loads cleanly even though TENANT_A_ADMIN_TOKEN / OAUTH_TOKEN_URL are unset!
    const contract = await loadDomainContract(file, { stage: 'prod' }, {});
    expect(Object.keys(contract.personas)).toEqual(['tenantA_admin', 'tenantB_oauth']);
    expect(contract.authz?.rules).toHaveLength(1);
    expect(contract.authz?.reportUnmappedOperations).toBe(true);
  });

  it('rejects unknown persona or targetTenant references and rejects literal secret fields', async () => {
    const badRef = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
personas:
  tenantA_admin:
    type: bearer-env
    env: TOKEN_A
authz:
  tenants: {}
  rules:
    - operationId: listUsers
      targetTenant: missingTenant
      allow: [ghostPersona]
`);

    await expect(loadDomainContract(badRef, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringContaining('missingTenant'),
    });

    const literalToken = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
personas:
  bad:
    type: bearer-env
    env: TOKEN_A
    token: hardcoded-secret
`);

    await expect(loadDomainContract(literalToken, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });
  });

  it('validates input section defaults and rejects unknown input.persona', async () => {
    const valid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
personas:
  member:
    type: bearer-env
    env: MEMBER_TOK
input:
  persona: member
`);

    const contract = await loadDomainContract(valid, {}, {});
    expect(contract.input).toEqual({
      persona: 'member',
      defaultMaxLength: 16384,
      maxProbesPerOperation: 12,
      probes: ['nul-byte', 'length-limit', 'type-confusion'],
      excludeOperations: [],
    });

    const invalid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
input:
  persona: unknown_persona
`);

    await expect(loadDomainContract(invalid, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringContaining('unknown_persona'),
    });
  });

  it('validates zap section defaults and rejects unknown zap.persona', async () => {
    const valid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
personas:
  scanner:
    type: bearer-env
    env: SCANNER_TOK
zap:
  persona: scanner
`);

    const contract = await loadDomainContract(valid, {}, {});
    expect(contract.zap).toEqual({
      mode: 'passive',
      runner: 'docker',
      image: 'ghcr.io/zaproxy/zaproxy:stable',
      binaryPath: 'zap.sh',
      persona: 'scanner',
      timeoutMs: 300_000,
      maxRuleDurationInMins: 2,
      excludePluginIds: [],
    });

    const invalid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
zap:
  persona: missing_zap_persona
`);

    await expect(loadDomainContract(invalid, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringContaining('missing_zap_persona'),
    });
  });

  it('validates optional browser section defaults and route format', async () => {
    const valid = await writeTempContract(`
target:
  name: b2b-web
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
browser:
  baseUrl: https://app.example.com
  routes:
    - /login
    - /dashboard
`);

    const contract = await loadDomainContract(valid, {}, {});
    expect(contract.browser).toEqual({
      baseUrl: 'https://app.example.com',
      routes: ['/login', '/dashboard'],
      sessionCookiePatterns: [],
      timeoutMs: 15_000,
    });
  });

  it('validates exploratory section defaults, traceOut resolution, and rejects invalid config', async () => {
    const valid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
exploratory:
  traceOut: ./artifacts/traces.jsonl
`);

    const contract = await loadDomainContract(valid, {}, {});
    expect(contract.exploratory).toEqual({
      baseUrl: 'http://localhost:11434/v1',
      model: 'qwen4:35b-a3b-nvfp4',
      maxSteps: 15,
      maxRequests: 30,
      timeoutMs: 60_000,
      temperature: 0.2,
      traceOut: './artifacts/traces.jsonl',
      focus: [
        'bola-idor',
        'bfla-privilege-escalation',
        'mass-assignment',
        'business-logic',
      ],
    });
    expect(contract.resolvedTraceOutPath).toBe(
      path.resolve(path.dirname(valid), './artifacts/traces.jsonl'),
    );

    const overridden = await loadDomainContract(
      valid,
      { traceOut: '/tmp/custom-traces.jsonl' },
      {},
    );
    expect(overridden.resolvedTraceOutPath).toBe('/tmp/custom-traces.jsonl');

    const invalid = await writeTempContract(`
target:
  name: b2b-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
exploratory:
  baseUrl: ftp://localhost:11434/v1
  maxSteps: 999
`);

    await expect(loadDomainContract(invalid, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });
  });

  it('validates declaredAuth selectors, schemes, required reason, and publicRoutes overlaps', async () => {
    const valid = await writeTempContract(`
target:
  name: gateway-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
publicRoutes:
  - method: GET
    path: /health
    reason: Health check
declaredAuth:
  - operationId: listProfiles
    scheme: api-key
    header: x-api-key
    reason: Gateway enforces API key
  - method: GET
    path: /v1/orders
    scheme: bearer
    reason: Gateway enforces JWT
  - pathPrefix: /v1/internal
    scheme: basic
    reason: Internal proxy enforces basic auth
`);

    const contract = await loadDomainContract(valid, {}, {});
    expect(contract.declaredAuth).toHaveLength(3);
    expect(contract.declaredAuth[0]).toMatchObject({
      operationId: 'listProfiles',
      scheme: 'api-key',
      header: 'x-api-key',
      reason: 'Gateway enforces API key',
    });
    expect(contract.declaredAuth[1]).toMatchObject({
      method: 'GET',
      path: '/v1/orders',
      scheme: 'bearer',
    });
    expect(contract.declaredAuth[2]).toMatchObject({
      pathPrefix: '/v1/internal',
      scheme: 'basic',
    });

    const missingReason = await writeTempContract(`
target:
  name: gateway-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
declaredAuth:
  - operationId: listProfiles
    scheme: bearer
`);
    await expect(loadDomainContract(missingReason, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });

    const missingApiKeyHeader = await writeTempContract(`
target:
  name: gateway-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
declaredAuth:
  - operationId: listProfiles
    scheme: api-key
    reason: Gateway key
`);
    await expect(loadDomainContract(missingApiKeyHeader, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });

    const multipleSelectors = await writeTempContract(`
target:
  name: gateway-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
declaredAuth:
  - operationId: listProfiles
    pathPrefix: /v1
    scheme: bearer
    reason: Ambiguous selector
`);
    await expect(loadDomainContract(multipleSelectors, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
    });

    const publicOverlap = await writeTempContract(`
target:
  name: gateway-api
  openapi: ./openapi.yaml
  baseUrl: https://api.example.com
publicRoutes:
  - method: GET
    path: /health
    reason: Health check
declaredAuth:
  - method: GET
    path: /health
    scheme: api-key
    header: x-api-key
    reason: Conflicts with publicRoutes
`);
    await expect(loadDomainContract(publicOverlap, {}, {})).rejects.toMatchObject({
      code: 'CONFIG_INVALID',
      exitCode: 2,
      message: expect.stringMatching(/GET \/health[\s\S]*publicRoutes/),
    });
  });
});
