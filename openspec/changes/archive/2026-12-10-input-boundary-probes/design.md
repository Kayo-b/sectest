# Design

## Context

See [proposal.md](./proposal.md) for motivation and [input-boundary-checks/spec.md](./specs/input-boundary-checks/spec.md) for normative requirements.

Change 1 built OpenAPI surface discovery, `ProbeClient` (centralized redaction + passive hygiene fan-out + prod lock), and reporting; Change 2 added `CredentialResolver` and `subjectKey`-discriminated findings. Change 3 attaches the Layer 3 `input` check (`prodSafe: false`) cleanly onto those existing primitives.

## Goals / Non-Goals

**Goals:**
- Extract `maxLength` on parameters and top-level `application/json` `requestBody` object schemas during `discoverTargetSurface` without breaking existing `SurfaceOperation` consumers.
- Keep Layer 3 strictly bounded and deterministic (zero randomness, hard `maxProbesPerOperation` cap, one mutated field per probe on top of a minimal valid base payload).
- Reuse `CredentialResolver` so Layer 3 probes pass authentication on protected endpoints and actually exercise input validation logic.

**Non-Goals:**
- Deep nested recursive object graph synthesis (target top-level object properties and 1-level nested properties if trivial; keep payload generation simple and predictable).
- Blind fuzzing, grammar mutation, or multi-megabyte DoS payloads (cap oversized string length to `Math.min(targetLength, 65536)` to prevent accidental memory spikes or proxy timeouts on shared test environments).

## Decisions

### 1. OpenAPI Schema Extension (`src/surface/types.ts` & `src/surface/openapi.ts`)

- Extend `ParameterSchemaHint` with optional `maxLength?: number` and `minLength?: number`.
- Add optional `requestBody?: RequestBodySchemaHint` on `SurfaceOperation`:
  ```ts
  export interface BodyPropertyHint {
    name: string;
    required: boolean;
    schema: ParameterSchemaHint;
  }

  export interface RequestBodySchemaHint {
    contentType: 'application/json';
    required: boolean;
    properties: BodyPropertyHint[];
  }
  ```
- During `discoverTargetSurface`, inspect `op.requestBody?.content?.['application/json']?.schema`: if `type === 'object'` (or has `properties`), extract sorted property definitions (merging simple `allOf` object properties when present).
- **Rationale:** Deterministic property ordering guarantees identical probe selection across Node runs when `maxProbesPerOperation` caps the probe list.

### 2. Minimal Valid Base Payload + Single-Field Mutation (`src/checks/input/generator.ts`)

- For any operation with a JSON `requestBody`, construct a minimal valid base object satisfying `required` fields using deterministic sentinels (`resolveSentinelForSchema`, respecting `maxLength` so the base payload itself is valid!).
- For each candidate target (path params, query params, JSON body properties) in deterministic order, generate at most one probe per enabled probe kind (`nul-byte`, `length-limit`, `type-confusion`) up to `maxProbesPerOperation` (default `12`):
  - `nul-byte` (applicable to `string` params/body fields):
    - path/query: raw `%00` segment (`probe%00test`) — note: constructed directly on the URL path/query so `URLSearchParams` does not double-encode `%00` into `%2500`!
    - JSON body: `"probe\u0000test"` (valid JSON `\u0000` escape!).
  - `length-limit` (applicable to `string` params/body fields):
    - target length: `Math.min((schema.maxLength ?? defaultMaxLength) + 1, 65_536)` for JSON body fields; for query/path params cap at `Math.min((schema.maxLength ?? 4096) + 1, 4096)` so HTTP `414 URI Too Long` at the reverse proxy isn't misread as app validation unless `maxLength` is smaller!
    - string value: `'a'.repeat(targetLen)`.
  - `type-confusion`:
    - `integer` / `number` -> `"not-a-number"`
    - `boolean` -> `"not-a-boolean"`
    - `string` (JSON body only, since query/path params are always strings on the wire) -> `{ unexpected: true }`
    - `array` (JSON body) -> `"not-an-array"`
    - `object` (JSON body) -> `["not-an-object"]`
- **Rationale:** Mutating one field at a time on a valid base payload isolates which exact field lacks validation, and keeping raw `%00` un-double-encoded in query/path avoids false passes caused by `URLSearchParams` escaping `%` to `%25`.

### 3. Discriminated Findings & Redacted Bounded Evidence

- Layer 3 findings set `subjectKey: "probe=${probeKind}|field=${location}:${fieldName}"` so distinct field failures on the same operation produce distinct fingerprints and can be baselined independently.
- `ProbeClient`'s `redactText` already truncates response excerpts; ensure `FindingEvidence.details` records `probeLength` (numeric) rather than echoing a 16KB oversized payload string into JSON/JUnit/SARIF reports!

### 4. Opt-In Behavior When `input` Config Is Omitted

- Mirror Change 2's safe default:
  - In `--stage prod`: `input` is `prodSafe: false` — skipped automatically in default runs, and rejected with exit code `2` (`STAGE_CHECK_NOT_ALLOWED`) if explicitly requested via `--layers input`.
  - In `--stage test`: when `--layers input` is explicitly requested OR `input` config block is present in `sectest.yaml`, Layer 3 runs! When neither `--layers input` nor an `input:` block is specified, Layer 3 stays quiet so existing Layer-1/Layer-2-only `--stage test` runs don't unexpectedly start sending oversized/NUL-byte payloads!
- **Rationale:** Explicit activation via `input:` in `sectest.yaml` or `--layers input` avoids surprising existing test suites while still making `sectest run -c sectest.yaml --stage test --layers input` work zero-config against any OpenAPI spec!

## Risks / Trade-offs

- **[Risk] Double-encoding `%00` in `URL` / `URLSearchParams`** → **Mitigation:** Support pre-encoded raw query strings or encode path/query NUL probe cleanly in `ProbeClient` (`rawQuery` or preserving `%00` in `path`) and verify the exact raw wire `req.url` in unit tests!
- **[Risk] Large 16KB+ strings in query/path hit proxy 414 before app code** → **Mitigation:** Cap query/path oversized probes at `4096` (or `maxLength + 1` when smaller) and keep `defaultMaxLength` (`16384`) for JSON body fields; treat `413 Payload Too Large` and `414 URI Too Long` as valid rejection (not findings).
- **[Risk] Mutating `POST`/`PUT` probe accepted with `2xx` creates a test record in test stage** → **Mitigation:** Restricted strictly to `--stage test`, bounded by `maxProbesPerOperation`, and teams can list sensitive endpoints in `input.excludeOperations`.
