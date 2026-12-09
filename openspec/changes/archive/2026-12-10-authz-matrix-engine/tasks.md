# Tasks

## 1. Contract Schema and Core Type Extensions

- [x] 1.1 Extend `src/config/schema.ts` and `src/config/loader.ts` with typed `personas` schemas (`bearer-env`, `api-key-env`, `basic-env`, `oauth2-client-credentials`, `http-login`, `custom`), `authz` (`tenants` with `forbiddenLeakMarkers`, `rules`, `reportUnmappedOperations`), optional `baseline[].persona`, and cross-reference validation (all referenced personas and tenants exist); verify unit tests cover valid configs, unknown persona/tenant rejection, and backward compatibility with Layer-1-only contracts.
- [x] 1.2 Extend `src/engine/types.ts`, `src/policy/fingerprint.ts`, and `src/policy/baseline.ts` with optional `subjectKey`/`persona`/`targetTenant` fields on findings, discriminated fingerprinting (preserving identical fingerprints when `subjectKey` is omitted), and persona-scoped baseline matching; verify unit tests confirm Layer 1 fingerprints remain unchanged and multi-persona findings get distinct fingerprints.

## 2. Pluggable Credential Providers and Resolver

- [x] 2.1 Implement built-in credential providers (`src/auth/types.ts`, `src/auth/providers.ts`) supporting `bearer-env`, `api-key-env` (header/query/cookie), `basic-env`, `oauth2-client-credentials` (strict TLS, form POST, `access_token` extraction), and `http-login` (JSON POST with `bodyEnv`, safe dot-path `tokenPath` extraction); verify unit tests cover every provider against a local mock auth server, missing env var errors, failed exchange redaction, and strict TLS failure.
- [x] 2.2 Implement `CredentialResolver` (`src/auth/resolver.ts`) and register custom `CredentialProvider` support on `PluginRegistry` (`src/engine/registry.ts`) with lazy per-run Promise caching; verify unit tests confirm concurrent calls invoke OAuth2/login once, custom providers resolve cleanly, and prod-stage runs never trigger persona resolution.

## 3. Layer 2 Authz Matrix Checks and Runner Integration

- [x] 3.1 Implement `authz.matrix` check (`src/checks/authz/matrix.ts`, `prodSafe: false`) evaluating `deny` assertions before `allow` assertions for `cross-tenant` (`authz.cross-tenant-access`, `authz.cross-tenant-data-leak`), `privilege-escalation` (`authz.privilege-escalation`), `5xx` (`authz.error-on-denied-access`), unexpected deny statuses (`authz.unexpected-deny-status`), and allow-persona sanity (`authz.allowed-persona-denied`); verify unit tests cover BOLA/IDOR, BFLA, 403 marker leak, expired allow token, and `verifyAllow: false`.
- [x] 3.2 Implement `authz.unmapped-operation` coverage check (`src/checks/authz/coverage.ts`, `prodSafe: false`) and export `BUILT_IN_AUTHZ_CHECKS` (`src/checks/authz/index.ts`); verify unit tests confirm unmapped protected operations emit `low` findings while declared public routes and mapped rules do not.
- [x] 3.3 Wire `authz` rules validation (verifying rules match OpenAPI operations in `validate` and `run`), `CredentialResolver`, and `BUILT_IN_AUTHZ_CHECKS` into `src/engine/runner.ts`, `src/index.ts`, and `src/cli/index.ts` (including no-op when `authz` is absent and not explicitly requested vs exit code `2` when `--layers authz` is requested with no rules); verify unit tests cover prod hard-block (exit `2`, zero requests), explicit `--layers authz` missing-rules error, and `sectest validate` unknown-operation detection.

## 4. Documentation and End-to-End Integration Verification

- [x] 4.1 Update `README.md` with Layer 2 (`personas`, `authz.tenants`, `authz.rules`, `reportUnmappedOperations`) schema documentation, rule IDs, and `--stage test --layers auth,authz` CI examples; verify documented options match `sectest run --help`.
- [x] 4.2 Extend `tests/fixtures/mock-api-server.ts` and add `tests/e2e-authz.test.ts` reproducing multi-tenant BOLA/IDOR, BFLA fail-open admin check, cross-tenant 403 error marker leakage, OAuth2 client-credentials + HTTP login mock token endpoints, hardened multi-tenant enforcement, and prod-stage rejection; verify E2E tests pass for vulnerable (exit `1`), baselined (exit `0`), prod-rejected (exit `2`), and hardened (exit `0`) runs with zero unredacted secrets in CLI, JSON, JUnit, and SARIF outputs.
- [x] 4.3 Run full verification suite (`npm run typecheck`, `npm run build`, `npm test`, and compiled CLI smoke run with `--stage test --layers auth,authz`); verify all unit and E2E tests pass cleanly.
