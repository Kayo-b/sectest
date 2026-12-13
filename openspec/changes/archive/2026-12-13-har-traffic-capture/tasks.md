# Tasks

## 1. HAR Contract Schema and Loader

- [x] 1.1 Extend `src/config/schema.ts`, `src/config/loader.ts`, `src/engine/types.ts`, and `src/cli/index.ts` with optional `har` contract config (`file`, `includeHosts`, `excludePathPatterns`, `detectShadowEndpoints`, `replayUnauthenticated`, `replayAsPersonas`, `replayMutating`, `maxReplayRequests`), CLI `--har <path>` override, `'har'` in `Layer`, and `har.replayAsPersonas` cross-reference validation; verify unit tests cover schema defaults, `--har` override, and unknown persona rejection.
- [x] 1.2 Implement HAR 1.2 types (`src/har/types.ts`) and loader (`src/har/loader.ts`) supporting host/static-asset filtering, auth-presence detection, OpenAPI template matching, and full header/URL/body secret redaction; verify unit tests assert out-of-scope hosts/assets are filtered and raw session tokens/cookies never leak.

## 2. HAR Security Checks and Runner Integration

- [x] 2.1 Implement offline passive HAR audit (`src/checks/har/passive.ts`, `prodSafe: true`) and shadow endpoint check (`src/checks/har/shadow.ts`, `prodSafe: true`); verify unit tests catch stack traces, unsafe CORS, secrets, and undocumented shadow endpoints with zero HTTP requests.
- [x] 2.2 Implement test-stage-only differential HAR replay (`src/checks/har/replay.ts`, `prodSafe: false`) covering `har.replay-unauthenticated-access` and `har.replay-cross-persona-access` with `maxReplayRequests` cap and read-only default; wire `BUILT_IN_HAR_CHECKS` and `harTraffic` into `src/engine/runner.ts` and `src/index.ts`; verify unit tests confirm prod runs zero replay requests while test stage catches unauth and cross-persona BOLA.

## 3. Documentation and End-to-End Verification

- [x] 3.1 Update `README.md` with Playwright `recordHar` + `sectest --har` usage and rule IDs; add `tests/e2e-har.test.ts` covering offline prod HAR audit, shadow endpoint detection, test-stage cross-persona BOLA replay against the local mock server, and zero token leaks across CLI/JSON/JUnit/SARIF; verify `npm run typecheck`, `npm run build`, `npm test`, and `openspec validate --all --strict` all pass.
