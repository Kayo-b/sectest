# sectest

A CI-native web, application, and API security testing harness designed to integrate deterministic security assertions directly into QA and deployment pipelines.

## Mission

Bring repeatable, low-noise application security checks into everyday QA and CI workflows—catching runtime authentication, gateway-wiring, authorization, and hygiene regressions before or immediately after deploy, even for domains that do not yet have a full QA test suite.

## Scope

### Implemented (Layer 1 + Passive Hygiene)
- **OpenAPI 3.0 / 3.1 surface discovery:** Resolves local `$ref` definitions, OpenAPI global/operation security inheritance, and deterministic path-parameter sentinels.
- **Stage safety guardrails:** Fail-safe default `--stage prod` restricts HTTP probes strictly to read-only methods (`GET`, `HEAD`, `OPTIONS`), blocks test-only check layers, enforces strict TLS certificate verification, and disables automatic redirect following.
- **Layer 1 auth boundary checks:**
  - `auth.missing-credential` (`critical`) / `auth.error-on-unauthenticated` (`high`) / `auth.unexpected-unauthenticated-status` (`medium`)
  - `auth.empty-credential-accepted` (`critical`) — detects endpoints accepting empty or whitespace-only API keys or bearer/basic headers
  - `auth.invalid-credential-accepted` (`critical`) — detects fail-open authorizers accepting dummy invalid credentials
  - `auth.undeclared-public-route` (`high`) — flags OpenAPI operations with no effective security scheme not explicitly listed in `publicRoutes`
- **Passive response hygiene (zero extra requests):**
  - `hygiene.stack-trace-leak` (`medium`) — detects Node, Java, Python, Go, and SQL error traces
  - `hygiene.cors-wildcard-credentials` (`high`) — detects `*` / reflected untrusted `Origin` paired with `Access-Control-Allow-Credentials: true`
  - `hygiene.secret-in-response` (`high`) — detects leaked private keys, AWS keys, GitHub tokens, and unexpected JWTs with automatic `[REDACTED]` evidence masking
- **CI policy & reporting:** Deterministic fingerprints, expiring baseline suppressions, configurable severity gate (`--fail-on`), exit codes (`0` pass, `1` finding above threshold, `2` config/guardrail/transport error), and `cli`, `json`, `junit`, and `sarif` (SARIF 2.1.0) outputs.

### Planned Roadmap
- **Layer 2 (`authz-matrix-engine`):** Domain-owned Role × Tenant authorization matrix (BOLA/IDOR and BFLA) with pluggable credential providers (test stage only).
- **Layer 3 (`input-boundary-probes`):** Schema-driven bounded probes for NUL bytes, oversized strings, and type confusion (test stage only).
- **Phase 2+ Pluggable Packs:** Playwright browser checks (CSP, cookie flags, token storage), headless OWASP ZAP adapter fed by QA traffic, and future enterprise adapters.

### Out of Scope
- Network/port scanning and host discovery
- Blind protocol or binary fuzzing
- SAST, dependency/CVE scanning, and source-repo secret scanning

## Quickstart

```bash
npm install
npm run build
```

Create a domain contract (`sectest.yaml`):

```yaml
target:
  name: b2b-user-management
  openapi: ./openapi.yaml
  baseUrl: ${TARGET_BASE_URL}

stage: prod # prod (read-only lock, default) | test

publicRoutes:
  - method: GET
    path: /health
    reason: "Load balancer liveness probe"

pathParams:
  accountId: "00000000-0000-4000-8000-000000000001"

baseline:
  - ruleId: auth.missing-credential
    operationId: legacyStatus
    reason: "Tracked in SEC-123"
    expires: "2027-01-15"

policy:
  failOn: high # critical | high | medium | low | info

http:
  timeoutMs: 10000
  concurrency: 5
  delayMs: 0
```

Validate your contract and OpenAPI spec without sending HTTP requests:

```bash
TARGET_BASE_URL=https://api.example.com npx sectest validate -c sectest.yaml
```

Run post-deploy read-only checks on production:

```bash
TARGET_BASE_URL=https://api.example.com npx sectest run -c sectest.yaml --stage prod
```

Run against test stage and export CI artifacts:

```bash
# SARIF 2.1.0 (GitHub Code Scanning / security dashboards)
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage test \
  --fail-on high \
  --format sarif \
  -o results.sarif

# JUnit XML (CI test reports)
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage prod \
  --format junit \
  -o results.xml
```

## CLI Reference

```text
sectest validate -c <file>

sectest run -c <file>
  --stage <prod|test>          Execution stage (overrides sectest.yaml; defaults to prod)
  --layers <layers>            Comma-separated layers (e.g. auth,hygiene)
  --fail-on <severity>         Fail threshold: critical, high, medium, low, info
  --format <format>            Output format: cli, json, junit, sarif (default: cli)
  -o, --output <path>          Write report to file instead of stdout
  --base-url <url>             Override target.baseUrl
  --concurrency <n>            Max concurrent HTTP probes
  --timeout-ms <ms>            Per-request timeout in ms
  --delay-ms <ms>              Optional pacing delay between probes in ms
```

### Exit Codes
- `0`: Run completed with no active findings meeting or exceeding `failOn`.
- `1`: One or more active findings met or exceeded `failOn`.
- `2`: Configuration error, invalid OpenAPI spec, stage guardrail violation, or fatal transport/TLS error.

## Development

```bash
npm run typecheck
npm test
npm run build
```
