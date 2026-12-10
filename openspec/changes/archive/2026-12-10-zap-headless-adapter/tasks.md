# Tasks

## 1. ZAP Contract Schema and Core Types

- [x] 1.1 Extend `src/config/schema.ts` and `src/engine/types.ts` with optional `zap` contract config (`mode`, `runner`, `image`, `binaryPath`, `persona`, `timeoutMs`, `maxRuleDurationInMins`, `excludePluginIds`), cross-reference validation verifying `zap.persona` exists in `personas`, and injectable `ZapExecutor` seam; verify unit tests cover defaults, invalid `zap.persona` rejection, and backward compatibility.
- [x] 1.2 Define ZAP Automation Framework and `traditional-json` report types (`src/checks/external/zap-types.ts`); verify `npm run typecheck` passes with strict mode.

## 2. ZAP Automation Framework Plan Generator and Alert Normalizer

- [x] 2.1 Implement pure ZAP Automation Framework YAML generator (`src/checks/external/zap-plan.ts`) scoping strictly to OpenAPI + `baseUrl` (no `spider`/`spiderAjax`), emitting `passiveScan-wait`, conditional `activeScan` (`mode: active`), `traditional-json` `report`, and `${SECTEST_ZAP_AUTH_VALUE}` env placeholders when persona credentials are provided; verify unit tests confirm valid YAML, zero spider jobs, passive vs active structure, and zero raw secrets in generated YAML.
- [x] 2.2 Implement pure ZAP JSON report normalizer (`src/checks/external/zap-parser.ts`) mapping `riskcode` -> severity, `pluginid` -> `zap.<pluginid>`, alert URLs -> OpenAPI path templates for stable fingerprints, filtering `excludePluginIds`, and redacting secrets from `uri`/`evidence`/`otherinfo`; verify unit tests cover all risk levels, OpenAPI template matching, exclusions, and secret redaction.

## 3. Headless Executor, Active Check, and Engine Wiring

- [x] 3.1 Implement headless ZAP executor (`src/checks/external/zap-executor.ts`) supporting `docker` (passing auth env vars by bare `-e NAME`, never `=value` in argv) and `local` (`zap.sh`) with isolated temp workspace cleanup and clean `ZAP_RUNNER_UNAVAILABLE`/`ZAP_EXECUTION_FAILED` exit-code-`2` errors; verify unit tests cover missing binary error handling, temp directory cleanup, and Docker argument construction (asserting secrets never appear in argv or plan file).
- [x] 3.2 Implement `external.zap` active check (`src/checks/external/zap-check.ts`, `prodSafe: false`), export `BUILT_IN_EXTERNAL_CHECKS` (`src/checks/external/index.ts`), and wire into `src/engine/runner.ts` and `src/index.ts`; verify unit tests cover `--stage prod --layers external` hard rejection (exit `2`, zero launches), opt-in activation, and persona resolution + injection.

## 4. Documentation and End-to-End Integration Verification

- [x] 4.1 Update `README.md` with headless OWASP ZAP adapter (`external` layer) configuration reference, passive vs active nightly CI examples, Docker vs local runner notes, and `zap.<pluginid>` baseline suppression examples; verify documented options match `sectest run --help`.
- [x] 4.2 Add `tests/e2e-zap.test.ts` running full CLI + JSON/JUnit/SARIF output via an injectable mock `ZapExecutor` producing realistic ZAP `traditional-json` alerts, verifying alert-to-OpenAPI mapping, `zap.<pluginid>` expiring baseline suppression (`exit 0`), unbaselined failure (`exit 1`), `--stage prod --layers external` rejection (`exit 2`), and zero raw secrets in plan files or any output format.
- [x] 4.3 Run full verification suite (`npm run typecheck`, `npm run build`, `npm test`, and `openspec validate --all --strict`); verify all unit, E2E, and spec checks pass cleanly.
