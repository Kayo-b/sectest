# Tasks

## 1. Project Setup and Core Interfaces

- [x] 1.1 Initialize TypeScript ESM project (`package.json` with `bin.sectest`, `tsconfig.json`, `vitest.config.ts`, `.gitignore`) and install minimal dependencies (`@apidevtools/swagger-parser`, `commander`, `yaml`, `zod`, `typescript`, `tsx`, `vitest`, `@types/node`); verify `npm run typecheck` and `npm test` run cleanly.
- [x] 1.2 Define shared core types and plugin seams (`src/engine/types.ts`, `src/surface/types.ts`, `src/index.ts`) covering `TargetSurface`, `SurfaceOperation`, `EffectiveSecurity`, `Stage`, `Finding`, `RunSummary`, `ActiveCheck`, `PassiveInspector`, `Reporter`, and reserved `CredentialProvider`; verify `npm run typecheck` passes with strict mode.

## 2. Domain Contract and OpenAPI Surface Discovery

- [x] 2.1 Implement `sectest.yaml` Zod schema (`src/config/schema.ts`) and loader (`src/config/loader.ts`) with `${ENV_VAR}` interpolation, fail-safe default `stage: prod`, CLI override precedence, and actionable validation errors; verify unit tests cover valid load, missing env vars, invalid schema, and stage precedence.
- [x] 2.2 Implement OpenAPI 3.0/3.1 loader (`src/surface/openapi.ts`) with local `$ref` dereferencing, operation enumeration, and OpenAPI security inheritance (`global`, operation override, `security: []`); verify unit tests cover all three inheritance cases in YAML and JSON specs.
- [x] 2.3 Implement deterministic path-parameter sentinel substitution (`src/surface/sentinels.ts`) honoring `pathParams` overrides and OpenAPI schema types/formats (`uuid`, `integer`, `string`); verify unit tests assert deterministic URLs for overridden and sentinel params.

## 3. Guarded HTTP Probe Client and Stage Guardrails

- [x] 3.1 Implement centralized header/body secret redaction (`src/http/redactor.ts`) masking sensitive headers (`authorization`, `cookie`, `set-cookie`, `x-api-key`, `*token*`, `*secret*`, `*key*`) and secret value patterns with `[REDACTED]`; verify unit tests confirm raw credentials never survive redaction.
- [x] 3.2 Implement `ProbeClient` (`src/http/probe-client.ts`) enforcing the hard `prod` read-only method lock (`GET`, `HEAD`, `OPTIONS`), strict default TLS verification, `redirect: 'manual'`, timeouts, concurrency cap, automatic `PassiveInspector` fan-out, and redacted exchange capture; verify unit tests cover prod method blocking, manual redirects (no redirect following), timeout handling, and strict TLS failure against a self-signed local HTTPS server.

## 4. Passive Response Hygiene Inspectors

- [x] 4.1 Implement stack trace / internal error detector (`src/checks/hygiene/stack-trace.ts` -> `hygiene.stack-trace-leak`) with bounded redacted excerpts; verify unit tests match Node, Java, Python, and SQL stack traces and ignore clean structured JSON errors.
- [x] 4.2 Implement unsafe CORS detector (`src/checks/hygiene/cors.ts` -> `hygiene.cors-wildcard-credentials`) and response secret leak detector (`src/checks/hygiene/secret-leak.ts` -> `hygiene.secret-in-response`, redacting matched values); verify unit tests cover vulnerable and safe headers/bodies and confirm raw secrets are redacted.

## 5. Layer 1 Auth Boundary Checks and Runner

- [x] 5.1 Implement `auth.undeclared-public-route` and `auth.missing-credential` / `auth.error-on-unauthenticated` / `auth.unexpected-unauthenticated-status` checks (`src/checks/auth/unauthenticated.ts`) respecting `publicRoutes`; verify unit tests cover `200`, `401`, `403`, `302`, `404`, `500`, and declared vs undeclared public routes.
- [x] 5.2 Implement `auth.empty-credential-accepted` (`src/checks/auth/empty-credential.ts`) and `auth.invalid-credential-accepted` (`src/checks/auth/invalid-credential.ts`) for `http` (`bearer`/`basic`) and `apiKey` (header/query) schemes; verify unit tests cover both vulnerable `2xx` responses and `401`/`403` rejections with redacted evidence.
- [x] 5.3 Implement check/reporter registry (`src/engine/registry.ts`) and execution runner (`src/engine/runner.ts`) enforcing `prodSafe` check compatibility, `prod` mutating-operation skipping (reporting skipped counts), concurrency limits, and check/passive result aggregation; verify unit tests confirm test-only checks fail fast with exit code `2` on `prod` without issuing HTTP requests.

## 6. Policy Engine, Baselines, and CI Reporters

- [x] 6.1 Implement deterministic fingerprinting (`src/policy/fingerprint.ts`), expiring baseline matching (`src/policy/baseline.ts`), and severity fail-gate evaluation (`src/policy/gate.ts`); verify unit tests confirm stable fingerprints across hostnames, active baseline suppression, expired baseline warnings, and `failOn` thresholds.
- [x] 6.2 Implement `cli`, `json`, `junit`, and `sarif` (SARIF 2.1.0) reporters (`src/reporters/*.ts`); verify unit tests validate JSON structure, JUnit `<testsuite>`/`<testcase>`/`<failure>` XML, SARIF 2.1.0 schema fields (`version`, `tool.driver.rules`, `results`, `partialFingerprints`), and `[REDACTED]` evidence across all four formats.

## 7. CLI Entrypoint and Documentation

- [x] 7.1 Implement CLI commands (`src/cli/index.ts`): `sectest run -c <file> [--stage prod|test] [--layers ...] [--fail-on ...] [--format cli|json|junit|sarif] [--output <path>]` and `sectest validate -c <file>` with exit codes `0`, `1`, and `2`; verify unit tests exercise CLI option parsing, stdout vs `--output` file writing, and exit-code mapping.
- [x] 7.2 Update `README.md` with quickstart usage, `sectest.yaml` schema reference, stage safety behavior, and CI integration examples (JUnit + SARIF); verify documented CLI flags match `sectest --help`.

## 8. End-to-End Integration and Verification

- [x] 8.1 Build a local mock API fixture (`tests/fixtures/mock-api-server.ts` + sample OpenAPI spec) reproducing both vulnerable routes (silently disabled auth returning `200`, empty `X-Api-Key` accepted, malformed bearer accepted, undeclared public order route, `500` stack trace leak, wildcard CORS with credentials, mutating `DELETE` route) and hardened equivalents; verify E2E tests pass for `--stage prod` (mutating skipped, expected findings caught, exit `1`), `--stage test` (mutating probed), active vs expired baselines, and hardened target (exit `0`).
- [x] 8.2 Run full verification suite (`npm run typecheck`, `npm test`, and CLI smoke runs producing CLI, JSON, JUnit, and SARIF outputs against the mock server); verify all checks pass with zero unredacted secrets in any output artifact.
