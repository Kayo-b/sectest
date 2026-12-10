# Tasks

## 1. Browser Contract Schema and Snapshot Types

- [x] 1.1 Extend `src/config/schema.ts`, `src/engine/types.ts`, and `package.json` with optional `browser` contract config (`baseUrl`, `routes`, `storageStatePath`, `sessionCookiePatterns`, `timeoutMs`), `BrowserDriver` seam in `CheckExecutionContext`, and optional `peerDependencies`/`peerDependenciesMeta` entry for `playwright`; verify unit tests cover valid `browser` config, defaults, and backward compatibility.
- [x] 1.2 Define normalized browser snapshot and structural `PlaywrightPageLike` interfaces (`src/checks/browser/types.ts`); verify `npm run typecheck` passes with strict mode.

## 2. Pure Browser Security Inspectors

- [x] 2.1 Implement CSP and document header inspectors (`src/checks/browser/inspectors.ts`) covering `browser.csp-missing` (including report-only distinction), `browser.csp-unsafe-directive` (`'unsafe-inline'`, `'unsafe-eval'`, `*`), `browser.clickjacking-unprotected`, and `browser.missing-nosniff`; verify unit tests cover vulnerable, report-only, and hardened header sets.
- [x] 2.2 Implement session cookie and web-storage inspectors in `src/checks/browser/inspectors.ts` covering `browser.cookie-missing-httponly` (excluding CSRF cookies), `browser.cookie-missing-secure` (HTTPS origins), `browser.cookie-weak-samesite`, and `browser.token-in-web-storage` (JWTs, Bearer strings, auth-named keys with `[REDACTED]` values); verify unit tests assert zero raw cookie or storage token leakage.

## 3. Playwright Adapter, Active Check, and Engine Wiring

- [x] 3.1 Implement lazy dynamic-import Playwright driver (`createPlaywrightBrowserDriver` with strict `ignoreHTTPSErrors: false` and actionable `BROWSER_DRIVER_MISSING` exit-code-`2` error when absent) and inline `inspectPlaywrightPage` helper (`src/checks/browser/playwright-adapter.ts`); verify unit tests exercise `inspectPlaywrightPage` with a structural mock `Page` and verify clean `BROWSER_DRIVER_MISSING` handling.
- [x] 3.2 Implement `browser.security` active check (`src/checks/browser/check.ts`, `prodSafe: false`), export `BUILT_IN_BROWSER_CHECKS` (`src/checks/browser/index.ts`), and wire into `src/engine/runner.ts` and `src/index.ts`; verify unit tests cover `--stage prod --layers browser` hard rejection (exit `2`), missing `browser.routes` validation when explicitly requested, and multi-route finding aggregation.

## 4. Documentation and End-to-End Integration Verification

- [x] 4.1 Update `README.md` with Layer 6 (`browser`) configuration reference, rule IDs, optional Playwright installation note, CLI example (`--stage test --layers browser`), and inline Playwright E2E test snippet (`inspectPlaywrightPage`); verify documented CLI options match `sectest run --help`.
- [x] 4.2 Add `tests/e2e-browser.test.ts` testing full CLI + JSON/JUnit/SARIF output against vulnerable and hardened local HTML pages via a mock/fetch-backed `BrowserDriver`, confirming exit `1` on vulnerable pages, exit `0` on hardened pages, exit `2` on `--stage prod --layers browser`, and zero raw cookie/storage tokens in all 4 report formats.
- [x] 4.3 Run full verification suite (`npm run typecheck`, `npm run build`, `npm test`, and `openspec validate --all --strict`); verify all checks pass cleanly.
