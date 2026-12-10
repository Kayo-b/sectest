# Design

## Context

See [proposal.md](./proposal.md) for motivation and [zap-headless-adapter/spec.md](./specs/zap-headless-adapter/spec.md) for normative requirements.

`sectest`'s native Layers 1–3 (`auth`, `authz`, `input`, `hygiene`) run with zero external containers. Change 5 attaches OWASP ZAP cleanly under the `external` layer (`prodSafe: false`) via `PluginRegistry` so teams can opt into deeper passive or active ZAP scans in staging/nightly CI without changing their OpenAPI spec, personas, baselines, or SARIF/JUnit pipelines.

## Goals / Non-Goals

**Goals:**
- Separate pure plan generation (`zap-plan.ts`), pure JSON report parsing/mapping (`zap-parser.ts`), and subprocess/Docker execution (`zap-executor.ts`) behind a clean `ZapExecutor` interface.
- Keep raw secrets completely off disk: plan files reference `${SECTEST_ZAP_AUTH_VALUE}` and `docker run -e SECTEST_ZAP_AUTH_VALUE` forwards the variable from the child process environment without putting the token on the command line (avoiding `/proc` or `ps` argv leakage!).
- Ensure 100% deterministic unit and E2E testability without requiring Docker or a live ZAP container on CI or developer machines.

**Non-Goals:**
- Managing persistent ZAP daemons, interactive proxy sessions, or Playwright-to-ZAP traffic forwarding (reserved for a future proxy-capture enhancement).
- Mapping ZAP HTML/Markdown reports (ZAP `traditional-json` is canonical and structured).

## Decisions

### 1. Module Layout (`src/checks/external/`)

```text
src/checks/external/
  zap-types.ts      # ZapExecutor, ZapExecutionInput, ZapExecutionOutput, ZapJsonReport types
  zap-plan.ts       # Pure ZAP Automation Framework YAML generator (OpenAPI + replacer + report)
  zap-parser.ts     # Pure ZAP traditional-json -> RawFinding[] normalizer + OpenAPI path matcher
  zap-executor.ts   # Default docker / local zap.sh runner with temp workspace + cleanup
  zap-check.ts      # zapHeadlessCheck (ActiveCheck, layer: 'external', prodSafe: false)
  index.ts          # Exports BUILT_IN_EXTERNAL_CHECKS, buildZapPlan, parseZapReport, createDefaultZapExecutor
```

### 2. Passing Credentials Safely Without Disk or `ps` Argv Leakage

- When `zap.persona` resolves to an auth header (e.g., `Authorization: Bearer ...` or `X-Api-Key: ...`), `zap-plan.ts` configures ZAP's `replacer` job (or `env.vars` + `requestor`/auth header rule) referencing `${SECTEST_ZAP_AUTH_VALUE}` and header name `${SECTEST_ZAP_AUTH_HEADER}`.
- In `docker` mode, `zap-executor.ts` passes `-e SECTEST_ZAP_AUTH_HEADER -e SECTEST_ZAP_AUTH_VALUE` (bare names without `=value`!) so Docker inherits the values from `spawn`'s `env` object — keeping secrets out of BOTH the mounted `plan.yaml` file AND the `docker` process argument list (`ps aux`)!
- In `local` mode, `spawn` receives `{ ...process.env, SECTEST_ZAP_AUTH_HEADER, SECTEST_ZAP_AUTH_VALUE }` directly.
- **Rationale:** Prevents credential leakage in crash dumps, temp files, CI command logs, and process listings.

### 3. OpenAPI Path Template Matching for Stable Fingerprints

- ZAP alerts report concrete instance URLs (e.g., `https://staging.example.com/v1/accounts/11111111-1111-4111-8111-111111111111/users?foo=bar`) and HTTP methods (`GET`).
- `zap-parser.ts` converts each OpenAPI `pathTemplate` (`/v1/accounts/{accountId}/users`) into a regex (`^/v1/accounts/[^/]+/users$`) and matches the alert's pathname + method against `surface.operations` (preferring exact literal matches before parameterized templates).
- If matched, the finding uses the normalized OpenAPI `pathTemplate` and `operationId`, producing identical fingerprints across staging/ephemeral hosts and allowing existing `sectest.yaml` `baseline` entries (by `operationId` or `method + path`) to suppress ZAP alerts cleanly! If unmatched (e.g., root/server-level alert), it falls back to the normalized alert pathname.

### 4. Opt-In Activation in `test` Stage

- Mirrors Layers 2 & 3:
  - In `--stage prod`: `external` layer (`prodSafe: false`) is skipped in default runs and hard-blocked (`STAGE_CHECK_NOT_ALLOWED`, exit code `2`) if `--layers external` is explicitly requested.
  - In `--stage test`: `zapHeadlessCheck` runs ONLY when `contract.zap` is defined OR `--layers external` is explicitly requested (keeps fast PR `test` runs free of Docker/ZAP overhead unless teams explicitly enable it in nightly/pre-release jobs!).

### 5. Localhost Networking Hint for Docker Mode

- In `docker` mode, if `target.baseUrl` uses `127.0.0.1` or `localhost`, `zap-executor.ts` rewrites the container-side target URL to `host.docker.internal` (with `--add-host=host.docker.internal:host-gateway` on Linux) OR allows `zap.networkHost` override, while preserving the original `target.baseUrl` in `sectest` reports.
- Mounts a fresh temp directory (`os.tmpdir()/sectest-zap-*`) containing a copy of the OpenAPI spec (or URL if HTTP), `zap-plan.yaml`, and output `zap-report.json` — and deletes the temp directory in a `finally` block.

## Risks / Trade-offs

- **[Risk] ZAP exits non-zero (e.g. exit code `2` in ZAP Automation Framework means warnings, not fatal failure!)** → **Mitigation:** Check whether `zap-report.json` was successfully written and parses as valid JSON; only treat non-zero exit as `ZAP_EXECUTION_FAILED` when no valid report was produced or the process failed to launch/timed out.
- **[Risk] ZAP activeScan on a large API exceeds CI job timeout** → **Mitigation:** Default `zap.mode` to `passive`; enforce `maxRuleDurationInMins` (default `2`) and subprocess `timeoutMs` (default `300_000`) with clean process kill on timeout.
- **[Risk] ZAP evidence/otherinfo echoes auth headers or sensitive tokens** → **Mitigation:** Pipe every ZAP alert `evidence`, `otherinfo`, `attack`, and `uri` through `redactText`/`redactUrl` before building `RawFinding`.
