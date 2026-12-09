# Design

## Context

`sectest` is a greenfield TypeScript (Node 20+, ESM) CLI and library. See [proposal.md](./proposal.md) for motivation and scope, and `specs/*/spec.md` for normative behavior contracts.

Key constraints shaping the architecture:
- Must run with zero external daemons or containers on PRs and post-deploy prod hooks.
- Must provide clean plugin/extension seams so upcoming layers (`authz-matrix-engine`, `input-boundary-probes`), external packs (Playwright browser checks, headless OWASP ZAP adapter), and future enterprise adapters attach without modifying core engine orchestration.
- Must enforce stage safety (`prod` read-only lock) and credential redaction centrally rather than relying on individual checks to remember them.

## Goals / Non-Goals

**Goals:**
- Establish a modular TypeScript package layout (`src/config`, `src/surface`, `src/http`, `src/engine`, `src/checks`, `src/policy`, `src/reporters`, `src/cli`).
- Centralize stage enforcement, TLS policy, request throttling/timeouts, and evidence redaction in a shared HTTP probe gateway (`ProbeClient`).
- Define stable TypeScript interfaces for `ActiveCheck`, `PassiveInspector`, `CredentialProvider` (stubbed/reserved seam for Change 2), and `Reporter` so third-party or enterprise packs can register cleanly.
- Provide a self-contained local mock target fixture in `tests/` reproducing every historical failure class for deterministic E2E testing.

**Non-Goals:**
- Implementing interactive TUI dashboards, distributed runners, or persistent finding databases.
- Supporting Swagger 2.0 conversion in Change 1 (OpenAPI 3.0 / 3.1 only; Swagger 2.0 can be added as an optional converter later).
- Executing arbitrary JavaScript/browser contexts in Change 1 (reserved for the Playwright pack).

## Decisions

### 1. Package & Module Layout

```text
src/
  index.ts                 # Library exports (runSectest, plugin interfaces)
  cli/
    index.ts               # CLI entry (sectest run / validate)
  config/
    schema.ts              # Zod schema for sectest.yaml
    loader.ts              # YAML load + ${ENV_VAR} interpolation + CLI overrides
  surface/
    types.ts               # TargetSurface, SurfaceOperation, EffectiveSecurity
    openapi.ts             # OpenAPI 3.x parser + $ref deref + security inheritance
    sentinels.ts           # Deterministic path/query param substitution
  http/
    probe-client.ts        # Guarded HTTP client (stage lock, TLS, timeout, redaction)
    redactor.ts            # Header/body secret redaction helper
  engine/
    types.ts               # ActiveCheck, PassiveInspector, RunContext, Finding
    registry.ts            # Built-in + external check/reporter registration
    runner.ts              # Concurrency-bounded execution + passive hook fan-out
  checks/
    auth/                  # Layer 1 active checks (missing/empty/invalid/undeclared)
    hygiene/               # Passive inspectors (stack traces, CORS, secrets)
  policy/
    fingerprint.ts         # Stable SHA-256 fingerprint (ruleId + method + templatePath)
    baseline.ts            # Expiring baseline matching + expired warnings
    gate.ts                # Severity ordering + failOn evaluation
  reporters/
    cli.ts | json.ts | junit.ts | sarif.ts
```

- **Rationale:** Keeping `src/index.ts` as a programmatic API alongside `src/cli/index.ts` lets future enterprise wrappers or Playwright fixtures invoke `sectest` either in-process or via CLI without duplicating logic.
- **Alternative considered:** Monorepo (packages/core, packages/cli, packages/checks) on day 1. Rejected for Change 1 to avoid workspace boilerplate before a second pack exists; the folder boundaries above map 1:1 to packages if/when splitting into a monorepo for enterprise distribution.

### 2. Centralized Guarded `ProbeClient` Instead of Raw `fetch` in Checks

- All active checks MUST execute HTTP calls through `ProbeClient.send(request)` rather than calling `fetch` directly.
- `ProbeClient` enforces:
  1. **Hard stage lock:** Rejects non-`GET|HEAD|OPTIONS` methods if `stage === 'prod'` (defense in depth on top of runner filtering).
  2. **Strict TLS:** Uses Node's default TLS verification with no option to silently disable it in core.
  3. **Request safety:** Per-request timeout (default `10_000ms`), configurable concurrency cap (default `5`), `redirect: 'manual'` (so a `302` to a login page isn't silently followed and misclassified as `200`!), and a clear `User-Agent: sectest/<version>`.
  4. **Automatic passive inspection & redaction:** Every `ProbeResponse` is passed to all registered `PassiveInspector`s, and every captured request/response snapshot stored as finding evidence is automatically sanitized via `redactor.ts` before leaving `ProbeClient`.
- **Rationale:** Centralizing guardrails guarantees that no future check (or third-party pack) can accidentally mutate prod, leak an `Authorization` header into SARIF output, or skip passive hygiene checks.
- **Alternative considered:** Relying on each check to sanitize evidence and check stage. Rejected because a single buggy check could violate prod-safety or leak credentials in CI logs.

### 3. OpenAPI Parsing & Dereferencing

- Use `@apidevtools/swagger-parser` (or `@readme/openapi-parser`) for OpenAPI 3.0/3.1 YAML/JSON loading and local `$ref` dereferencing, plus `yaml` for `sectest.yaml` and `zod` for contract validation.
- Use `commander` for CLI argument parsing and `vitest` + `tsx` for dev/test execution.
- **Rationale:** Mature, zero-native-addon pure JS/TS packages keep installation fast and portable across macOS/Linux CI runners.
- **Alternative considered:** Hand-rolling `$ref` resolution. Rejected due to edge cases in component parameters, path-level vs operation-level parameters, and circular schema references.

### 4. Redirect Handling (`302` / `301` on Auth Endpoints)

- `ProbeClient` uses `redirect: 'manual'`.
- For unauthenticated API probes, `401`/`403` passes, `2xx` emits `critical` (`auth.missing-credential`), `5xx` emits `high` (`auth.error-on-unauthenticated`), and `3xx`/`404`/other non-`401`/`403` statuses emit `medium` (`auth.unexpected-unauthenticated-status`).
- **Rationale:** Following redirects would turn an OIDC login-page redirect into a false `200 OK` critical finding and send probe traffic to external IdP hosts. Manual redirect handling avoids both false positives and unintended third-party requests.

### 5. Deterministic Fingerprints & Extensible Finding Schema

- Fingerprint formula: `sha256("${ruleId}|${method.toUpperCase()}|${openApiPathTemplate}").slice(0, 16)`.
- Notice it hashes the **OpenAPI path template** (`/accounts/{accountId}/users`), not the materialized URL or base hostname, so fingerprints remain identical across ephemeral preview URLs, staging, and prod.
- Finding records include `layer` (`auth` | `hygiene` | future `authz` | `input` | `browser` | `external`) and `tags` (e.g. `['prod-safe', 'owasp-api2']`) to support future filtering and enterprise compliance mapping.

### 6. Extensibility Seams for Upcoming Changes & Enterprise Edition

- **Check Registry (`CheckPlugin`):** `{ id, layer, prodSafe: boolean, run(ctx): Promise<Finding[]> }`. Change 2 (`authz`) and Change 3 (`input`) register plugins with `prodSafe: false`.
- **Passive Inspector Registry (`PassiveInspector`):** `{ id, inspect(exchange): Finding[] }`. Runs automatically on every `ProbeClient` exchange.
- **Reporter Registry (`Reporter`):** `{ format, render(report): string }`. Enterprise adapters can register custom sinks (e.g., Jira/Slack/internal API) via the same interface.
- **Auth Provider Seam (reserved type in `engine/types.ts`):** Not executed in Change 1, but leaving `personas?: Record<string, unknown>` extensible in contract design ensures backward-compatible evolution of `sectest.yaml` in Change 2.

## Risks / Trade-offs

- **[Risk] Sentinel path parameters return `404` before auth middleware runs on some frameworks** → **Mitigation:** Document that `404` on unauthenticated probes indicates route resolution before auth (which still fails `401`/`403` expectation—catching auth-order misconfigurations too, and teams can supply realistic IDs in `pathParams` in test stage if needed).
- **[Risk] Rate limits or WAFs on prod trigger `429` during post-deploy sweeps** → **Mitigation:** Bound default concurrency (`5`), add optional `--delay-ms` pacing, and distinguish transport/`429` errors from `2xx` auth bypasses rather than misreporting `429` as an auth pass or crash.
- **[Risk] OpenAPI specs drift from deployed routes (shadow endpoints not in OpenAPI)** → **Mitigation:** Acknowledged limitation of Change 1; addressed in later phases via QA Playwright HAR/traffic harvesting layered onto the same `TargetSurface` model.
- **[Risk] Secret redaction regex misses custom token formats** → **Mitigation:** Redact by **header name allow/denylist** (`authorization`, `cookie`, `set-cookie`, `x-api-key`, `*token*`, `*secret*`, `*key*`) AND by **value pattern** (JWT, Bearer, AWS keys, private keys), plus never store raw probe credential strings in evidence objects.
