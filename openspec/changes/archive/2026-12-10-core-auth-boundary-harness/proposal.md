# Proposal

## Why

Past security incidents in target APIs were overwhelmingly runtime authentication and gateway-wiring failures (e.g., an OpenAPI `securityScheme` edit silently disabling a gateway authorizer, a health endpoint accepting an empty API key, and an unauthenticated endpoint returning customer data) that unit tests and static scans cannot detect. Teams need a fast, deterministic, OpenAPI-driven CLI harness that verifies authentication boundaries and response hygiene directly in QA and post-deploy CI pipelines—even for domains with no existing QA test suite.

## What Changes

- Initialize the `sectest` TypeScript (Node 20+, ESM) CLI and core library with pluggable check and reporter registries so future layers (authorization matrix, input boundaries, Playwright browser checks, OWASP ZAP adapter, and enterprise packs) attach without changing core orchestration.
- Add OpenAPI 3.x ingestion and domain security contract (`sectest.yaml`) validation to build a normalized target surface model per domain.
- Add hard stage-safety guardrails (`--stage prod` vs `--stage test`) so post-deploy prod checks run strictly read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`) and enforce TLS certificate verification.
- Implement Layer 1 authentication-boundary checks targeting concrete historical failure modes: missing credentials, empty/blank credentials, malformed/invalid credentials, and undeclared public endpoints.
- Implement built-in passive response hygiene checks running across all responses: stack trace / internal error leakage, unsafe CORS (`*` with credentials), and credential/PII echo detection.
- Implement deterministic findings with redacted evidence, expiring baseline suppressions, severity fail policies, CI exit codes, and CLI, JSON, JUnit XML, and SARIF 2.1.0 reporters.
- Add an automated test suite with a local mock target server reproducing both vulnerable and hardened API behaviors.

### Out of Scope

- Layer 2 cross-tenant / role authorization matrix (`authz-matrix-engine`, planned as Change 2).
- Layer 3 schema-driven input boundary probes such as NUL bytes and length limits (`input-boundary-probes`, planned as Change 3).
- Frontend/browser CSP and storage checks (Playwright pack) and external headless scanner adapters (OWASP ZAP).
- Server-side log-sink scanning, SAST, dependency/CVE scanning, network/port scanning, and blind fuzzing.

## Capabilities

### New Capabilities

- `surface-discovery`: Ingest OpenAPI 3.x specifications and domain security contracts (`sectest.yaml`) into a normalized surface of operations, effective security schemes, public-route allowlists, and safe path-parameter values. Addresses the coverage gap for APIs lacking existing QA test suites.
- `stage-guardrails`: Enforce execution-stage safety policies (`prod` read-only HTTP method lock, blocking non-prod-safe checks on prod, strict TLS verification) so post-deploy checks can run safely on production.
- `auth-boundary-checks`: Verify every protected endpoint rejects missing credentials, empty/blank credentials, and malformed credentials with `401`/`403`, and flag undeclared public routes. Directly targets silently disabled gateway authorizers, empty API key acceptance, and exposed unauthenticated endpoints.
- `passive-response-hygiene`: Inspect HTTP responses emitted during any check for stack traces/framework error leaks, unsafe CORS credential combinations, and credential/secret echoes without issuing extra requests.
- `ci-reporting-and-policy`: Normalize findings with stable fingerprints and redacted evidence, apply expiring baseline suppressions and severity gates, enforce deterministic CI exit codes, and emit CLI, JSON, JUnit XML, and SARIF 2.1.0 outputs.

### Modified Capabilities

<!-- None: greenfield project with no existing capabilities. -->

## Impact

- **New project files:** TypeScript package configuration (`package.json`, `tsconfig.json`, `vitest.config.ts`), `src/` modules (`cli`, `config`, `surface`, `engine`, `checks`, `reporters`), and `tests/` including a local mock vulnerable/hardened HTTP server fixture.
- **Dependencies:** Minimal runtime dependencies—OpenAPI 3.x parser/dereferencer, YAML parser, Zod schema validation, CLI argument parser, and native Node `fetch`.
- **CI integration:** Enables a zero-Docker, sub-minute post-deploy or pipeline step (`sectest run -c sectest.yaml --stage prod|test`) producing standard JUnit and SARIF artifacts.
