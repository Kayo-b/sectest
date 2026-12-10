# Proposal

## Why

While `sectest`'s native Layers 1–3 deliver fast, deterministic PR/post-deploy checks for authentication boundaries, multi-tenant authorization, and input limits, deeper pre-release or nightly web/API vulnerability coverage (such as OWASP ZAP's mature passive and active rule catalog) should not require maintaining duplicate payload engines or suffering ZAP's traditional CI pain points (blind spidering, broken OAuth/JWT auth, unbaselined noise). Integrating headless OWASP ZAP as an optional `external` adapter lets teams reuse the exact same OpenAPI surface, `CredentialResolver` personas, expiring baselines, and SARIF/JUnit CI pipeline.

## What Changes

- Extend `sectest.yaml` (backward-compatibly) with an optional `zap` configuration section (`mode: passive | active`, `runner: docker | local`, `image`, `binaryPath`, `persona`, `timeoutMs`, `maxRuleDurationInMins`, `excludePluginIds`) and cross-reference validation verifying `zap.persona` exists in `personas`.
- Implement a **ZAP Automation Framework YAML plan generator** (`src/checks/external/zap-plan.ts`) driven strictly from the target's OpenAPI specification and `baseUrl` (no blind spidering jobs), injecting resolved persona authentication via runtime environment variables (`${SECTEST_ZAP_AUTH_VALUE}` — never written in plaintext to plan files on disk) and configuring `traditional-json` report export.
- Implement a **ZAP alert normalizer** (`src/checks/external/zap-parser.ts`) that parses ZAP `traditional-json` output, maps ZAP `riskcode` (`3 -> high`, `2 -> medium`, `1 -> low`, `0 -> info`) and `pluginid` into `sectest` rule IDs (`zap.<pluginid>`), matches alert URLs back to OpenAPI path templates for stable cross-environment fingerprints, filters `excludePluginIds`, and redacts all credentials/secrets from evidence.
- Implement a pluggable headless **ZAP executor** (`src/checks/external/zap-executor.ts`) supporting `docker` (`ghcr.io/zaproxy/zaproxy:stable`), `local` (`zap.sh`), and an injectable `ZapExecutor` test/extension seam, failing fast with exit code `2` and actionable diagnostics if Docker or `zap.sh` is unavailable.
- Register the `external.zap` active check (`layer: 'external'`, `prodSafe: false` — hard-blocked in `--stage prod` with exit code `2` and zero container/process launches) in `PluginRegistry` and add comprehensive unit + E2E tests.

### Out of Scope

- Live intercepting proxy sidecar mode during Playwright E2E runs (can be layered onto the same parser/plan primitives in a follow-up change).
- Blind spidering (`spider` / `spiderAjax`), network/port scanning, or custom ZAP Jython/GraalJS script authoring.
- Requiring Docker or OWASP ZAP to be installed for native Layers 1–3 (`auth`, `authz`, `input`, `hygiene`).

## Capabilities

### New Capabilities

- `zap-headless-adapter`: Generates OpenAPI-scoped OWASP ZAP Automation Framework plans (no blind spidering), injects `CredentialResolver` persona auth strictly via runtime environment variables, executes headless ZAP via Docker or local binary in `test` stage only, and normalizes ZAP JSON alerts into `sectest` findings with redacted evidence, expiring baselines, and CI reporting.

### Modified Capabilities

<!-- None: extends sectest.yaml backward-compatibly and plugs into existing ActiveCheck / PluginRegistry / CredentialResolver / Policy seams without modifying archived specs. -->

## Impact

- **Affected modules:**
  - `src/config/schema.ts` & `src/engine/types.ts` (optional `zap` config block + `ZapExecutor` injectable seam on `CheckExecutionContext` and `EngineRunOptions`).
  - `src/checks/external/` (new module: `zap-plan.ts`, `zap-parser.ts`, `zap-executor.ts`, `zap-check.ts`, `index.ts`).
  - `src/engine/runner.ts` & `src/index.ts` (register `BUILT_IN_EXTERNAL_CHECKS`, wire `zap` config + `zapExecutor`, export plan/parser utilities).
  - `tests/` (unit tests for plan generation, secret-free plan files, alert parsing/URL-to-OpenAPI matching/redaction, prod-stage hard-blocking, missing binary/docker error handling, and E2E CLI tests using a deterministic mock `ZapExecutor`).
  - `README.md` (headless ZAP adapter configuration, Docker vs local usage, passive vs active nightly CI examples).
- **Dependencies:** Zero new npm dependencies (uses `node:child_process`, `yaml`, and existing `sectest` core).
