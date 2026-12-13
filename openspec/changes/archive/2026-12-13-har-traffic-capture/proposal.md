# Proposal

## Why

OpenAPI specs alone miss undocumented ("shadow") endpoints, real QA-exercised resource IDs, and realistic multi-field request payloads. Playwright can record standard HAR 1.2 traffic files during normal QA E2E runs with a single config line; ingesting those HAR files lets `sectest` run zero-request offline passive audits, detect OpenAPI shadow endpoints, and automatically replay real Tenant A requests unauthenticated or as Tenant B to catch BOLA/IDOR without hand-authoring every rule—while also supplying real traffic context to the upcoming exploratory agent.

## What Changes

- Extend `sectest.yaml` (backward-compatibly) with an optional `har` section (`file`, `includeHosts`, `excludePathPatterns`, `detectShadowEndpoints`, `replayUnauthenticated`, `replayAsPersonas`, `replayMutating`, `maxReplayRequests`) plus a CLI `--har <path>` override flag, validating `har.replayAsPersonas` against `personas`.
- Implement a HAR 1.2 loader & sanitizer (`src/har/loader.ts`, `src/har/types.ts`) that filters entries to in-scope hosts, ignores static asset requests (`.js`, `.css`, images, fonts), classifies whether each recorded request carried credentials, matches URLs against `TargetSurface` OpenAPI templates, and scrubs all live tokens/cookies before exposing redacted snapshots.
- Implement three HAR-backed security checks under a new `har` layer:
  - **Offline passive HAR audit (`har.passive`, `prodSafe: true`):** Runs all registered `PassiveInspector`s (stack traces, unsafe CORS, secret leaks) over recorded HAR responses with zero live HTTP traffic.
  - **Shadow endpoint detection (`har.shadow-endpoint`, `prodSafe: true`):** Flags in-scope API requests observed in the HAR that do not match any OpenAPI operation or `publicRoutes` entry (`medium`).
  - **Differential HAR replay (`har.replay`, `prodSafe: false`, `test` stage only):** Replays recorded authenticated `2xx` requests unauthenticated (`har.replay-unauthenticated-access`, `critical`) and authenticated as each persona in `har.replayAsPersonas` (`har.replay-cross-persona-access`, `critical`), bounded by `maxReplayRequests` and read-only by default (`replayMutating: false`).
- Expose `harTraffic` summary on `CheckExecutionContext` so downstream layers (such as the exploratory LLM agent) can consume real QA-observed endpoints, parameter values, and sample response shapes safely.

### Out of Scope

- Recording HAR files inside `sectest` itself (Playwright/QA runners produce the HAR file via `recordHar`).
- Storing or committing raw HAR files containing live tokens (treated as ephemeral CI inputs).
- Parsing non-HAR formats such as PCAP or proprietary Burp XML.

## Capabilities

### New Capabilities

- `har-traffic-capture`: Ingests Playwright/browser HAR 1.2 captures, runs zero-request offline passive hygiene audits, detects undocumented OpenAPI shadow endpoints, and performs test-stage-only differential replay (unauthenticated and cross-persona BOLA/IDOR) with strict redaction of all captured credentials.

### Modified Capabilities

<!-- None: extends sectest.yaml, CLI --har option, and CheckExecutionContext backward-compatibly without altering archived specs. -->

## Impact

- **Affected modules:**
  - `src/config/schema.ts`, `src/config/loader.ts`, `src/cli/index.ts` (optional `har` contract block, `--har <path>` CLI override, `replayAsPersonas` validation).
  - `src/har/` (new module: `types.ts`, `loader.ts` for HAR 1.2 parsing, static-asset filtering, OpenAPI matching, redaction).
  - `src/checks/har/` (new module: `passive.ts`, `shadow.ts`, `replay.ts`, `index.ts`).
  - `src/engine/types.ts`, `src/engine/runner.ts`, `src/index.ts` (add `'har'` to `Layer`, wire `har` checks & `harTraffic` context).
  - `tests/` (unit tests for HAR parsing/redaction/filtering, shadow detection, offline passive audit, differential replay, and E2E CLI tests).
  - `README.md` (Playwright `recordHar` + `sectest --har` workflow documentation).
- **Dependencies:** Zero new npm dependencies.
