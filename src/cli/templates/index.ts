export const SECTEST_YAML_TEMPLATE = `# Domain security contract for sectest.
# Credentials are referenced by environment variable name only.

target:
  name: example-api
  openapi: ./openapi.yaml
  # Override with --base-url or set TARGET_BASE_URL when using \${TARGET_BASE_URL}.
  baseUrl: https://staging.example.com

# Scaffold defaults to test stage. The engine defaults to prod when stage is omitted.
stage: test

# Routes intentionally reachable without credentials.
publicRoutes:
  - method: GET
    path: /health
    reason: Service liveness probe

# Optional contract-declared auth for gateway-protected routes omitted from OpenAPI.
# declaredAuth:
#   - pathPrefix: /v1
#     scheme: api-key
#     header: x-api-key
#     reason: API gateway enforces x-api-key

# Optional personas for test-stage checks. Environment variable names only.
personas:
  primary_user:
    type: bearer-env
    env: SECTEST_PRIMARY_TOKEN
    tenant: tenant-a
    role: member

# Optional expiring suppressions for accepted risks.
# baseline:
#   - ruleId: auth.undeclared-public-route
#     operationId: legacyEndpoint
#     reason: Tracked in security backlog
#     expires: "2027-01-15"

policy:
  failOn: high

http:
  timeoutMs: 10000
  concurrency: 5
  delayMs: 0
`;

export const ENV_EXAMPLE_TEMPLATE = `# Environment variable names read by sectest.yaml.
# Leave values empty in tracked files. Inject real values at runtime via CI secrets.

TARGET_BASE_URL=
SECTEST_PRIMARY_TOKEN=
`;
