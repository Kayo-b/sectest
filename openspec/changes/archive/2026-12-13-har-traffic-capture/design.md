# Design

## Context

See [proposal.md](./proposal.md) and [har-traffic-capture/spec.md](./specs/har-traffic-capture/spec.md).

## Goals / Non-Goals

**Goals:**
- Parse standard HAR 1.2 JSON cleanly (`log.entries[]`) with zero external dependencies.
- Keep `har.passive` and `har.shadow-endpoint` 100% offline and `prodSafe: true`, while keeping `har.replay` strictly `prodSafe: false` (`test` stage only).
- Provide a redacted `HarTrafficSummary` on `CheckExecutionContext` so Change 7 (`exploratory-llm-agent`) can see real QA-captured paths, query params, and redacted sample bodies without touching raw credentials.

**Non-Goals:**
- Replaying GraphQL subscriptions, WebSockets, or multipart binary uploads from HAR.

## Decisions

### 1. Module Boundaries (`src/har/` & `src/checks/har/`)

```text
src/
  har/
    types.ts        # HarTrafficSummary, NormalizedHarEntry
    loader.ts       # HAR 1.2 JSON loader, host/static-asset filter, OpenAPI matcher, redactor
  checks/
    har/
      passive.ts    # har.passive (prodSafe: true) -> runs PassiveInspectors offline
      shadow.ts     # har.shadow-endpoint (prodSafe: true) -> flags undocumented API routes
      replay.ts     # har.replay (prodSafe: false) -> unauth + cross-persona replay via ProbeClient
      index.ts      # BUILT_IN_HAR_CHECKS
```

### 2. Stage-Safe Split Within the `har` Layer

- Notice a subtle detail with `runner.ts`: in `runner.ts`, if the user explicitly passes `--stage prod --layers har`, `runner.ts` currently blocks an entire layer if ANY check in that layer has `prodSafe: false`!
- For `har`, offline passive + shadow checks ARE `prodSafe: true`, whereas `har.replay` is `prodSafe: false`.
- So let's place offline checks (`har.passive`, `har.shadow-endpoint`) under layer `'har'` with `prodSafe: true`, and `har.replay` under layer `'har'` with `prodSafe: false` — OR handle `har.replay` cleanly:
  - Actually, per `stage-guardrails` spec: "Every registered check MUST declare whether it is `prod-safe`. When stage is `prod`, the system SHALL refuse to execute any check not marked `prod-safe` and SHALL fail fast with exit code `2` if a user explicitly requests a test-only check or layer against `prod`."
  - If `har.replay` is registered with `layer: 'har-replay'` (`prodSafe: false`) OR if `har.replay` only runs when `stage === 'test'` while `har` (`har.passive`, `har.shadow-endpoint`) is `prodSafe: true`, wait — let's check our spec scenario!
  - Spec says:
    "GIVEN a contract with `har.replayAsPersonas: [tenantB_admin]`, WHEN `sectest run --stage prod --har qa.har --layers har` runs, THEN offline passive and shadow-endpoint checks run normally, and zero live replay HTTP requests are issued."
  - Making `har.replay` skip silently on `prod` inside `har` would conflict with `runner.ts` rejecting non-prodSafe checks when `--layers har` is explicit, UNLESS `har.replay` is its own layer `'har-replay'` (`prodSafe: false`, auto-included when `stage === 'test'` and HAR replay is enabled, AND hard-blocked on `--stage prod --layers har-replay`!) while `--layers har` runs the `prodSafe: true` offline HAR checks (and when `--stage test` runs `--layers har` with replay configured, `har.replay` runs cleanly too — or even cleaner: in `runner.ts`, a layer is only rejected on `prod` if *zero* checks in that layer are `prodSafe`!).
  - WAIT A SECOND — look how clean that rule is:
    - `authz` -> 0 prodSafe checks -> `--stage prod --layers authz` exits `2` (`STAGE_CHECK_NOT_ALLOWED`).
    - `input` -> 0 prodSafe checks -> `--stage prod --layers input` exits `2`.
    - `browser` -> 0 prodSafe checks -> `--stage prod --layers browser` exits `2`.
    - `external` -> 0 prodSafe checks -> `--stage prod --layers external` exits `2`.
    - `har` -> has `prodSafe: true` offline checks (`har.passive`, `har.shadow-endpoint`) AND `prodSafe: false` live check (`har.replay`): on `--stage prod --layers har`, `runner.ts` filters to `prodSafe: true` checks (zero live HTTP requests!), and on `--stage test --layers har`, all three (`har.passive`, `har.shadow-endpoint`, `har.replay`) run!
  - Zero extra layer name to memorize for users, 100% consistent with every existing test and `stage-guardrails`!

### 3. Stripping Auth Material Before Unauthenticated & Cross-Persona Replay

- `har/loader.ts` inspects each HAR entry's request headers/query to detect whether it carried auth (`authorization`, `cookie`, `x-api-key`, `api-key`, `x-auth-token`, or query keys matching `api_key`/`token`).
- During replay, `har/replay.ts` strips ALL auth/cookie/host/content-length/pseudo-headers (`:method`, `:path`, `cookie`, `authorization`, `x-api-key`, etc.), keeping only benign headers like `Accept` and `Content-Type`, then injects either nothing (unauthenticated replay) or `CredentialResolver.resolve(persona)` (cross-persona replay) via `ProbeClient`!
- Deduplicates replay targets by `(method, pathname)` (ignoring duplicate polling calls in a Playwright trace) and caps at `har.maxReplayRequests` (default `30`).
