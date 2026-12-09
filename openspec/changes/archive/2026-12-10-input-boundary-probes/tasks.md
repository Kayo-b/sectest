# Tasks

## 1. OpenAPI RequestBody Extraction and Contract Schema

- [x] 1.1 Extend `src/surface/types.ts`, `src/surface/sentinels.ts`, and `src/surface/openapi.ts` to extract `maxLength`/`minLength` on parameters and top-level `application/json` `requestBody` object properties (including simple `allOf` merges in deterministic sorted order); verify unit tests cover YAML/JSON extraction of query/path `maxLength` and `requestBody` properties.
- [x] 1.2 Extend `src/config/schema.ts` and `src/engine/types.ts` with optional `input` contract config (`persona`, `defaultMaxLength`, `maxProbesPerOperation`, `probes`, `excludeOperations`) and cross-reference validation verifying `input.persona` exists in `personas`; verify unit tests cover defaults, invalid `input.persona` rejection, and backward compatibility.

## 2. Bounded Input Probe Generator and Wire Encoding

- [x] 2.1 Support raw `%00` query/path preservation in `src/http/probe-client.ts` (avoiding `%2500` double-encoding while still redacting sensitive query keys); verify unit tests assert exact raw `req.url` containing `%00` arrives at a local HTTP server.
- [x] 2.2 Implement deterministic valid base-payload synthesis and bounded probe generation (`src/checks/input/generator.ts`) producing single-field `nul-byte`, `length-limit`, and `type-confusion` probes capped at `maxProbesPerOperation`; verify unit tests confirm deterministic ordering, budget capping, `maxLength + 1` sizing, and `defaultMaxLength + 1` fallback.

## 3. Layer 3 Input Boundary Check and Runner Wiring

- [x] 3.1 Implement `input.boundary` active check (`src/checks/input/boundary.ts`, `prodSafe: false`) and `src/checks/input/index.ts` emitting `input.nul-byte-server-error`/`input.nul-byte-accepted`, `input.length-limit-server-error`/`input.length-limit-missing`, `input.type-confusion-server-error`/`input.type-confusion-accepted`, and `input.probe-blocked-by-auth` with `subjectKey`-discriminated fingerprints and redacted bounded evidence; verify unit tests cover `500`, `2xx`, `400`/`413`/`414`/`422`, `401`/`403`, and `excludeOperations`.
- [x] 3.2 Wire `BUILT_IN_INPUT_CHECKS` and `input` contract context into `src/engine/runner.ts` and `src/index.ts` (hard-blocking `--stage prod --layers input` with exit code `2`, running in `test` stage when `--layers input` or `input:` config is present, and authenticating protected routes via `CredentialResolver`); verify unit tests confirm prod rejection with zero HTTP requests and clean test-stage execution.

## 4. Documentation and End-to-End Integration Verification

- [x] 4.1 Update `README.md` with Layer 3 `input` configuration schema, rule IDs, safety/budget bounds, and `--stage test --layers auth,authz,input` CI examples; verify documented flags match `sectest run --help`.
- [x] 4.2 Extend `tests/fixtures/sample-openapi.yaml` and `tests/fixtures/mock-api-server.ts` with input-validation routes (query NUL-byte `500`, unbounded text field `201`, wrong-type `500`, and hardened `400`/`422` equivalents) and add `tests/e2e-input.test.ts`; verify E2E tests pass for vulnerable (`exit 1`), hardened (`exit 0`), prod-rejected (`exit 2`), and zero raw secrets or oversized payload dumps in CLI/JSON/JUnit/SARIF outputs.
- [x] 4.3 Run full verification suite (`npm run typecheck`, `npm run build`, `npm test`, and compiled CLI smoke run with `--stage test --layers auth,authz,input`); verify all unit and E2E tests pass cleanly.
