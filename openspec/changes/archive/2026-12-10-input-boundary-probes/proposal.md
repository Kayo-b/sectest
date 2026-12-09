# Proposal

## Why

Operational alerts surfaced runtime input-validation gaps that static schema reviews missed: a NUL byte in a request parameter triggered an unhandled server `500` error, and a text field accepted unbounded input with no length limit. Teams need deterministic, OpenAPI-schema-driven input boundary checks (`input` layer, test stage only) that systematically verify NUL-byte handling, string length limits, and type validation across parameters and JSON request bodies without descending into noisy or unbounded blind fuzzing.

## What Changes

- Extend OpenAPI surface extraction (`src/surface/types.ts`, `src/surface/openapi.ts`) to capture `maxLength` constraints on parameters and top-level `application/json` `requestBody` object schemas (property names, types, formats, `maxLength`, `enum`, `required`).
- Extend `sectest.yaml` (backward-compatibly) with an optional `input` configuration section (`persona`, `defaultMaxLength`, `maxProbesPerOperation`, `probes`, `excludeOperations`) and cross-reference validation that `input.persona` exists in `personas`.
- Implement Layer 3 bounded, deterministic input boundary checks (`input` layer, `prodSafe: false` — hard-blocked in `--stage prod`), reusing Change 2's `CredentialResolver` so probes reach validation logic behind authentication:
  - **NUL byte probes:** `%00` in path/query parameters and `\u0000` in JSON string body fields -> flags `5xx` (`input.nul-byte-server-error`, `high`) and `2xx` acceptance (`input.nul-byte-accepted`, `medium`).
  - **Length boundary probes:** oversized strings exceeding OpenAPI `maxLength` (or `defaultMaxLength` ceiling when `maxLength` is omitted) -> flags `5xx` (`input.length-limit-server-error`, `high`) and `2xx` acceptance (`input.length-limit-missing`, `medium`).
  - **Type confusion probes:** wrong JSON/parameter types (object/array for string, non-numeric string for integer/number, non-boolean for boolean) -> flags `5xx` (`input.type-confusion-server-error`, `high`) and `2xx` acceptance (`input.type-confusion-accepted`, `medium`).
  - **Auth-blocked visibility:** flags `401`/`403` when `input.persona` is configured (`input.probe-blocked-by-auth`, `low`) so teams notice when a test persona cannot reach input validation.
- Enforce strict deterministic per-operation probe budgets (`maxProbesPerOperation`, default `12`) so CI runs remain fast and bounded.
- Extend the local mock API fixture and E2E test suite with NUL-byte 500, missing length limit, and type-confusion routes alongside hardened `400`/`422` validation routes.

### Out of Scope

- Blind/randomized fuzzing, mutation-based grammars, or unbounded payload dictionaries.
- Deep injection exploitation payloads (SQLi/XSS/SSRF exploitation belongs in dedicated packs or optional OWASP ZAP adapters).
- Running `input` probes against `prod` (strictly restricted to `--stage test`).
- Multipart/binary file-upload or XML/GraphQL request body probing (JSON bodies and path/query parameters only in Change 3).

## Capabilities

### New Capabilities

- `input-boundary-checks`: Generates bounded, deterministic, OpenAPI-driven NUL-byte, length-limit, and type-confusion probes in `test` stage against parameters and JSON request bodies, asserting clean `4xx` rejection (never `5xx` or unbounded `2xx` acceptance) while reusing `CredentialResolver` and enforcing strict redaction and prod-stage blocking.

### Modified Capabilities

<!-- None: extends OpenAPI SurfaceOperation metadata and sectest.yaml backward-compatibly and attaches via the existing ActiveCheck plugin registry seam. -->

## Impact

- **Affected modules:**
  - `src/surface/types.ts` & `src/surface/openapi.ts` (capture `maxLength` on parameters and `requestBody` JSON object property metadata).
  - `src/config/schema.ts` (optional `input` config block + `input.persona` cross-reference check).
  - `src/checks/input/` (new module: payload builder, bounded probe generator, `input.boundary` active check, `BUILT_IN_INPUT_CHECKS`).
  - `src/engine/types.ts`, `src/engine/runner.ts`, `src/index.ts` (pass `input` config in `CheckExecutionContext`, register `BUILT_IN_INPUT_CHECKS` by default, enforce prod-stage refusal and clean no-op/explicit-layer handling).
  - `tests/` (unit tests for schema extraction, payload/probe generation, Layer 3 checks, and E2E mock-server tests).
  - `README.md` (Layer 3 `input` config reference and rule IDs).
- **Dependencies:** Zero new runtime dependencies.
