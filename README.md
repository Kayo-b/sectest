# sectest

A CI-native web, application, and API security testing harness designed to integrate deterministic security assertions directly into QA and deployment pipelines.

## Mission

Bring repeatable, low-noise application security checks into everyday QA and CI workflows—catching runtime authentication, gateway-wiring, authorization, and hygiene regressions before or immediately after deploy, even for domains that do not yet have a full QA test suite.

## Scope

### Implemented (Layers 1–3 + Layer 6 Browser Pack + Passive Hygiene + Headless OWASP ZAP + HAR Capture + Exploratory LLM Agent)
- **OpenAPI 3.0 / 3.1 surface discovery:** Resolves local `$ref` definitions, OpenAPI global/operation security inheritance, parameter `maxLength` constraints, JSON `requestBody` schemas, and deterministic path-parameter sentinels.
- **Stage safety guardrails:** Fail-safe default `--stage prod` restricts HTTP probes strictly to read-only methods (`GET`, `HEAD`, `OPTIONS`), blocks test-only check layers (`authz`, `input`, `browser`, `external`, `exploratory`), enforces strict TLS certificate verification, and disables automatic redirect following.
- **Layer 1 auth boundary checks (`auth`, `prod-safe`):**
  - `auth.missing-credential` (`critical`) / `auth.error-on-unauthenticated` (`high`) / `auth.unexpected-unauthenticated-status` (`medium`)
  - `auth.empty-credential-accepted` (`critical`) — detects endpoints accepting empty or whitespace-only API keys or bearer/basic headers
  - `auth.invalid-credential-accepted` (`critical`) — detects fail-open authorizers accepting dummy invalid credentials
  - `auth.undeclared-public-route` (`high`): flags operations with no effective authentication scheme not listed in `publicRoutes`
  - Contract-declared authentication (`declaredAuth`): declares gateway-enforced `api-key`, `bearer`, or `basic` auth for operations whose OpenAPI spec omits security. Findings for these operations carry `authSource: contract`.
- **Layer 2 authorization matrix (`authz`, `test` stage only):**
  - Pluggable runtime credential resolution (`bearer-env`, `api-key-env`, `basic-env`, `oauth2-client-credentials`, `http-login`, and custom `CredentialProvider` plugins) — no hardcoded secrets allowed in `sectest.yaml`, lazy per-run token caching, strict TLS.
  - `authz.cross-tenant-access` (`critical`) — detects horizontal BOLA/IDOR cross-tenant access
  - `authz.privilege-escalation` (`critical`) — detects vertical BFLA role escalation
  - `authz.cross-tenant-data-leak` (`high`) — detects tenant markers leaked in denied (`403`/`404`) responses
  - `authz.error-on-denied-access` (`high`) / `authz.unexpected-deny-status` (`medium`)
  - `authz.allowed-persona-denied` (`medium`) — detects expired/broken allow-persona tokens preventing false-negative passes
  - `authz.unmapped-operation` (`low`) — flags protected OpenAPI operations without an `authz.rules` entry
- **Layer 3 schema-driven input boundaries (`input`, `test` stage only, bounded & deterministic):**
  - `input.nul-byte-server-error` (`high`) / `input.nul-byte-accepted` (`medium`) — `%00` in path/query and `\u0000` in JSON string body fields
  - `input.length-limit-server-error` (`high`) / `input.length-limit-missing` (`medium`) — oversized strings exceeding OpenAPI `maxLength` or `defaultMaxLength` ceiling
  - `input.type-confusion-server-error` (`high`) / `input.type-confusion-accepted` (`medium`) — deterministic wrong types on typed params and JSON fields
  - `input.probe-blocked-by-auth` (`low`) — flags when `input.persona` gets `401`/`403` before reaching validation
- **External headless OWASP ZAP adapter (`external`, `test` stage only, opt-in):**
  - Generates OpenAPI-scoped ZAP Automation Framework plans (zero blind spidering) with `passive` (default) or bounded `active` modes.
  - Injects `CredentialResolver` persona auth via runtime environment variables (never written to plan YAML or process argv).
  - Normalizes ZAP `traditional-json` alerts to `zap.<pluginid>` mapped back to OpenAPI path templates for unified expiring baselines and CLI/JSON/JUnit/SARIF reporting.
- **Layer 6 browser security pack (`browser`, `test` stage only, optional Playwright):**
  - `browser.csp-missing` (`medium`) / `browser.csp-unsafe-directive` (`medium`) — enforces non-report-only CSP without `'unsafe-inline'`, `'unsafe-eval'`, or `*`
  - `browser.clickjacking-unprotected` (`medium`) / `browser.missing-nosniff` (`low`)
  - `browser.cookie-missing-httponly` (`high`, excluding CSRF cookies) / `browser.cookie-missing-secure` (`high`) / `browser.cookie-weak-samesite` (`medium`)
  - `browser.token-in-web-storage` (`high`) — detects JWTs, Bearer tokens, and auth keys in `localStorage`/`sessionStorage` with automatic `[REDACTED]` masking
  - Usable both via CLI (`--layers browser`, dynamically loading optional `playwright`) and inline inside existing Playwright E2E suites via `inspectPlaywrightPage(page, { responseHeaders })`.
- **Playwright / browser HAR traffic capture (`har`, offline audit `prod-safe`, live replay `test` only):**
  - `har.passive` (`prod-safe`) — runs all passive hygiene inspectors offline against recorded HAR responses with zero live traffic
  - `har.shadow-endpoint` (`medium`, `prod-safe`) — flags undocumented endpoints observed in QA traffic that are missing from OpenAPI
  - `har.replay-unauthenticated-access` (`critical`, `test` only) & `har.replay-cross-persona-access` (`critical`, `test` only) — replays real QA-captured authenticated `2xx` requests stripped of auth and swapped with `har.replayAsPersonas` to catch BOLA/IDOR on real resource IDs
- **Sandboxed exploratory LLM agent (`exploratory`, `test` stage only, opt-in):**
  - Connects to any OpenAI-compatible `/v1/chat/completions` endpoint — defaults to local Ollama `qwen4:35b-a3b-nvfp4` (`http://localhost:11434/v1`) and switches seamlessly to hosted VPS/AWS vLLM or SGLang via `exploratory.baseUrl` + `exploratory.apiKeyEnv`.
  - Code-enforced sandbox: relative `/`-prefixed single-host path lock (zero off-host SSRF), persona-blind auth via `CredentialResolver` (model never sees raw tokens or env var names), hard `maxSteps`/`maxRequests` budgets, and an `ExchangeLedger` that rejects hallucinated findings without a verified `exchangeId`.
  - Exports redacted JSONL trajectories (`--trace-out traces.jsonl`) for benchmarking and future LoRA fine-tuning.
- **Passive response hygiene (`hygiene`, zero extra requests):**
  - `hygiene.stack-trace-leak` (`medium`) — detects Node, Java, Python, Go, and SQL error traces
  - `hygiene.cors-wildcard-credentials` (`high`) — detects `*` / reflected untrusted `Origin` paired with `Access-Control-Allow-Credentials: true`
  - `hygiene.secret-in-response` (`high`) — detects leaked private keys, AWS keys, GitHub tokens, and unexpected JWTs with automatic `[REDACTED]` evidence masking
- **CI policy & reporting:** Deterministic (and subject-discriminated) fingerprints, expiring baseline suppressions, configurable severity gate (`--fail-on`), exit codes (`0` pass, `1` finding above threshold, `2` config/guardrail/transport error), and `cli`, `json`, `junit`, and `sarif` (SARIF 2.1.0) outputs.

### Planned Roadmap
- **Enterprise adapters:** Org SSO/Vault credential providers, policy sync, log-sink hygiene, and dashboards.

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

# Optional contract-declared auth for gateway-protected routes omitted from OpenAPI security
declaredAuth:
  - pathPrefix: /v1/gateway
    scheme: api-key # api-key (requires header) | bearer | basic
    header: x-api-key
    reason: "API gateway enforces x-api-key on gateway routes"

pathParams:
  accountId: "00000000-0000-4000-8000-000000000001"

baseline:
  - ruleId: auth.missing-credential
    operationId: legacyStatus
    reason: "Tracked in SEC-123"
    expires: "2027-01-15"

# Optional Layer 2 (test stage only; ignored in --stage prod)
personas:
  tenantA_admin:
    type: bearer-env
    env: TENANT_A_ADMIN_TOKEN
    tenant: tenantA
    role: admin
  tenantA_member:
    type: http-login
    url: ${LOGIN_URL}
    body:
      username: member-a
    bodyEnv:
      password: TENANT_A_MEMBER_PASSWORD
    tokenPath: data.accessToken
    tenant: tenantA
    role: member
  tenantB_admin:
    type: oauth2-client-credentials
    tokenUrl: ${OAUTH_TOKEN_URL}
    clientIdEnv: TENANT_B_CLIENT_ID
    clientSecretEnv: TENANT_B_CLIENT_SECRET
    tenant: tenantB
    role: admin

authz:
  reportUnmappedOperations: true
  tenants:
    tenantA:
      params:
        accountId: "11111111-1111-4111-8111-111111111111"
        userId: "user-a-1"
      forbiddenLeakMarkers:
        - "alice@tenant-a.example"
  rules:
    - operationId: listAccountUsers
      targetTenant: tenantA
      allow: [tenantA_admin]
      deny:
        - persona: tenantB_admin
          classification: cross-tenant
    - operationId: deleteAccountUser
      targetTenant: tenantA
      allow: [tenantA_admin]
      verifyAllow: false
      deny:
        - persona: tenantA_member
          classification: privilege-escalation
        - persona: tenantB_admin
          classification: cross-tenant

# Optional Layer 3 (test stage only; bounded & deterministic)
input:
  persona: tenantA_admin
  defaultMaxLength: 16384
  maxProbesPerOperation: 12
  probes: [nul-byte, length-limit, type-confusion]
  excludeOperations: []

# Optional Headless OWASP ZAP adapter (test stage / nightly only; OpenAPI-scoped, no blind spidering)
zap:
  mode: passive # passive (default) | active
  runner: docker # docker | local
  image: ghcr.io/zaproxy/zaproxy:stable
  persona: tenantA_admin
  timeoutMs: 300000
  maxRuleDurationInMins: 2
  excludePluginIds: ["10027"]

# Optional Layer 6 browser checks (test stage only; requires optional `playwright` for CLI mode)
browser:
  baseUrl: https://app.example.com
  routes:
    - /login
    - /dashboard
  timeoutMs: 15000

# Optional Sandboxed Exploratory LLM Agent (test stage only; OpenAI-compatible API)
exploratory:
  baseUrl: http://localhost:11434/v1 # Local Ollama default; point to VPS/AWS vLLM endpoint in CI
  model: qwen4:35b-a3b-nvfp4
  # apiKeyEnv: EXPLORATORY_LLM_API_KEY # Optional Bearer token env var for hosted VPS/AWS endpoints
  maxSteps: 15
  maxRequests: 30
  timeoutMs: 60000
  temperature: 0.2
  traceOut: ./artifacts/traces.jsonl
  focus: [bola-idor, bfla-privilege-escalation, mass-assignment, business-logic]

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
# Run Layers 1, 2, and 3 against test stage with SARIF 2.1.0 output
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage test \
  --layers auth,authz,input,hygiene \
  --fail-on high \
  --format sarif \
  -o results.sarif

# Nightly / pre-release deep scan with headless OWASP ZAP (Docker or local zap.sh)
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage test \
  --layers external \
  --fail-on high \
  --format sarif \
  -o zap-results.sarif

# Sandboxed exploratory LLM run against local Ollama (qwen4:35b-a3b-nvfp4) + HAR traffic + trace capture
# 1. Start local Ollama: ollama serve
# 2. Run exploratory layer (for VPS/AWS hosted vLLM/SGLang, set exploratory.baseUrl + exploratory.apiKeyEnv)
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage test \
  --layers exploratory \
  --har ./qa-traffic.har \
  --trace-out ./artifacts/traces.jsonl \
  --format sarif \
  -o exploratory.sarif

# Fine-tuning workflow: collect redacted traces.jsonl across test targets, filter trajectories with
# verifiedFindingRuleIds.length > 0 and rejectedFindingsCount === 0, and use them to benchmark or
# LoRA fine-tune a base model before deploying to your hosted VPS/AWS endpoint.

# Inline Playwright E2E test hook (reuses your existing authenticated Playwright Page)
# import { inspectPlaywrightPage } from 'sectest';
# const findings = await inspectPlaywrightPage(page, { responseHeaders });

# JUnit XML (CI test reports)
TARGET_BASE_URL=https://staging.example.com npx sectest run \
  -c sectest.yaml \
  --stage prod \
  --format junit \
  -o results.xml
```

## Install and Init

Install a pinned release tarball or git tag in a consuming repository:

```bash
npm install --save-dev ./sectest-0.1.0.tgz
npx sectest --version
```

Scaffold a starter contract (`sectest.yaml`) and environment variable list (`.env.example`) in the current directory:

```bash
npx sectest init
```

The scaffold defaults to `stage: test` and lists environment variable names without values. Existing files are left unchanged unless `--force` is passed.

Two validated example contracts ship under `examples/`:
- `examples/api-key-gateway/`: OpenAPI spec without security declarations, protected through `declaredAuth` with `x-api-key`.
- `examples/bearer-authz-matrix/`: multi-tenant bearer API with personas and Layer 2 authorization rules.

## CI Recipe

Run validation before probing, export SARIF 2.1.0 for code scanning and JUnit XML for test reporting, and gate the pipeline on exit codes:

```bash
npx sectest validate -c sectest.yaml

# Test-stage gate with SARIF 2.1.0 output
npx sectest run -c sectest.yaml --stage test --layers auth,authz,hygiene --fail-on high --format sarif -o artifacts/sectest.sarif

# Post-deploy production check (read-only HTTP methods only) with JUnit XML output
npx sectest run -c sectest.yaml --stage prod --layers auth,hygiene --fail-on high --format junit -o artifacts/sectest-junit.xml
```

CI pipelines interpret exit codes as follows:
- `0`: pass; no active findings meet or exceed `failOn`.
- `1`: fail; one or more active findings meet or exceed `failOn`.
- `2`: error; invalid contract, invalid OpenAPI spec, stage guardrail violation, or transport/TLS error.

Upload `artifacts/sectest.sarif` to the security scanner tab and `artifacts/sectest-junit.xml` to the CI test summary even when the command exits with code `1`.

## Contract Ownership Model

- The standalone `sectest` repository is the single source of engine code, rule IDs, and fingerprint logic.
- Consuming repositories, QA harnesses, and CI jobs pin a semver tag or commit. Consumers do not fork or patch copies of the engine.
- Domain teams own `sectest.yaml` in their service or test repositories, including `publicRoutes`, `declaredAuth`, `personas` (environment variable names only), `authz` rules, and expiring `baseline` entries.
- Changes to rule IDs or fingerprint inputs require a major or minor semver bump and release notes because existing baselines depend on them.

## Agent Plugin

The repository provides `.claude-plugin/plugin.json` and the `sectest-run` skill under `skills/sectest-run/SKILL.md`. The skill locates `sectest.yaml`, runs `sectest validate`, defaults to `--stage test`, asks for explicit confirmation before any `--stage prod` run, and never reads or prints credential values.

## CLI Reference

```text
sectest --version
sectest init [--force]
sectest validate -c <file>

sectest run -c <file>
  --stage <prod|test>          Execution stage (overrides sectest.yaml; defaults to prod)
  --layers <layers>            Comma-separated layers (e.g. auth,hygiene)
  --fail-on <severity>         Fail threshold: critical, high, medium, low, info
  --format <format>            Output format: cli, json, junit, sarif (default: cli)
  -o, --output <path>          Write report to file instead of stdout
  --base-url <url>             Override target.baseUrl
  --har <file>                 Path to Playwright/browser HAR 1.2 traffic capture
  --trace-out <path>           Append redacted exploratory agent JSONL trajectory to this path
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
