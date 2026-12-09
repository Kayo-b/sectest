# Proposal

## Why

Two of the highest-impact historical incidents were runtime authorization failures that Layer 1 unauthenticated checks cannot detect: a fail-open admin permission check allowing any valid B2B token to manage another account's users (BOLA/IDOR + BFLA), and cross-shop data access across tenants—plus an audit finding for real tokens hardcoded in test mocks. Teams need a declarative, test-stage-only authorization matrix engine (`authz` layer) where product teams define their roles, tenants, and access rules alongside OpenAPI, while `sectest` resolves persona credentials dynamically at runtime and verifies both horizontal and vertical isolation in CI.

## What Changes

- Extend `sectest.yaml` (backward-compatibly) with typed `personas` definitions and an `authz` section containing `tenants` fixture bindings, `rules` (`allow` / `deny` assertions per operation), and `reportUnmappedOperations`.
- Implement a pluggable `CredentialProvider` registry with built-in providers (`bearer-env`, `api-key-env`, `basic-env`, `oauth2-client-credentials`, `http-login`) that resolve persona credentials dynamically at runtime from environment variables, cache per-run tokens, enforce strict TLS, and forbid literal inline secrets in `sectest.yaml`.
- Implement the Layer 2 `authz` active check suite (`prodSafe: false` — hard-blocked in `--stage prod`):
  - Horizontal cross-tenant isolation (`authz.cross-tenant-access` / BOLA-IDOR) and cross-tenant marker leakage in denied responses (`authz.cross-tenant-data-leak`).
  - Vertical privilege escalation (`authz.privilege-escalation` / BFLA).
  - Error and unexpected-status handling on denied access (`authz.error-on-denied-access`, `authz.unexpected-deny-status`).
  - Allow-persona sanity verification (`authz.allowed-persona-denied`) so expired/broken test tokens cannot cause silent false-negative passes.
  - Coverage visibility for protected OpenAPI operations lacking an `authz` rule (`authz.unmapped-operation`).
- Extend finding fingerprinting for `authz` findings so distinct `(ruleId, method, path, persona, targetTenant)` failures produce distinct, stable fingerprints for baselining and reporting.
- Extend the local mock API fixture and E2E test suite to cover BOLA/IDOR, BFLA, cross-tenant error leakage, OAuth2 client_credentials and HTTP login token resolution, prod-stage hard blocking, and hardened multi-tenant enforcement.

### Out of Scope

- Layer 3 schema-driven input boundary probes such as NUL bytes and length limits (`input-boundary-probes`, planned as Change 3).
- Automatic resource seeding/harvesting from Playwright browser runs (Phase 2 QA traffic adapter).
- Browser-based OIDC/SSO interactive login flows (future Playwright/Enterprise credential provider pack).
- Running `authz` checks against `prod` (strictly restricted to `--stage test`).

## Capabilities

### New Capabilities

- `credential-providers`: Dynamically resolves and caches authentication headers or query parameters for named personas via environment-backed schemes (`bearer-env`, `api-key-env`, `basic-env`, `oauth2-client-credentials`, `http-login`) and a pluggable provider registry, structurally preventing hardcoded tokens in configs and redacting all secrets from errors and reports.
- `authz-matrix-checks`: Executes test-stage-only Role × Tenant authorization matrix checks against OpenAPI operations to catch BOLA/IDOR cross-tenant access, BFLA privilege escalation, cross-tenant data leakage, expired allow-persona false negatives, and unmapped protected operations.

### Modified Capabilities

<!-- None: Change 1 specs remain unarchived in openspec/changes/core-auth-boundary-harness; Change 2 extends sectest.yaml backward-compatibly and plugs into existing engine/registry/reporter seams. -->

## Impact

- **Affected modules:**
  - `src/config/schema.ts` & `src/config/loader.ts` (typed `personas` and `authz` contract sections, cross-reference validation that every rule references defined personas/tenants).
  - `src/auth/` (new module: credential provider registry, built-in providers, per-run token cache).
  - `src/checks/authz/` (new module: Layer 2 matrix checks + unmapped-operation coverage check).
  - `src/engine/types.ts`, `src/engine/registry.ts`, `src/engine/runner.ts`, `src/index.ts` (wire `CredentialResolver`, contract `authz` context, and default registration of `authz` checks).
  - `src/policy/fingerprint.ts` & `src/policy/baseline.ts` (optional `persona` / `targetTenant` discriminator in fingerprint + baseline matching so teams can baseline one persona/operation pair without silencing others).
  - `tests/` (unit tests for credential providers & authz matrix, extended local mock API server + E2E tests).
  - `README.md` (Layer 2 `personas` and `authz` configuration reference and CI examples).
- **Dependencies:** Zero new runtime dependencies (uses Node native `fetch`, existing `zod` and `yaml`).
