# Proposal

## Why

With API Layers 1–3 complete, web frontends (such as the B2B web UI identified in the planning notes) still need automated CI coverage for browser-level security controls—specifically Content Security Policy (CSP), anti-clickjacking headers, session cookie attributes, and bearer/JWT token leakage in `localStorage`/`sessionStorage`. Implementing this as a pluggable, optional-Playwright `browser` pack keeps API-only CI runs zero-browser while letting Playwright QA suites and `sectest` CLI share the exact same deterministic assertions and SARIF/JUnit reporting.

## What Changes

- Extend `sectest.yaml` (backward-compatibly) with an optional `browser` configuration section (`baseUrl`, `routes`, `storageStatePath`, `sessionCookiePatterns`, `timeoutMs`) targeting web UI routes in `test` stage.
- Implement pure, browser-engine-agnostic inspection logic (`src/checks/browser/inspectors.ts`) operating on a normalized `BrowserPageSnapshot` (document URL, response headers, cookies, `localStorage`/`sessionStorage` entries):
  - **CSP checks:** `browser.csp-missing` (`medium`) and `browser.csp-unsafe-directive` (`medium` for `unsafe-inline`, `unsafe-eval`, or `*` in `script-src`/`default-src`).
  - **Document security headers:** `browser.clickjacking-unprotected` (`medium` when neither `X-Frame-Options` nor CSP `frame-ancestors` is set) and `browser.missing-nosniff` (`low`).
  - **Session cookie hygiene:** `browser.cookie-missing-httponly` (`high`), `browser.cookie-missing-secure` (`high` on HTTPS origins), and `browser.cookie-weak-samesite` (`medium` on `SameSite=None` without `Secure`), always redacting raw cookie values.
  - **Web-storage token exposure:** `browser.token-in-web-storage` (`high`) detecting JWTs, `Bearer` tokens, or auth/token/secret keys in `localStorage`/`sessionStorage` while redacting raw values.
- Implement an optional Playwright driver adapter (`src/checks/browser/playwright-adapter.ts`) loaded lazily via dynamic `import('playwright')` (optional peer dependency, strict TLS `ignoreHTTPSErrors: false`, actionable exit-code-`2` error if Playwright is absent), plus an exported `inspectPlaywrightPage(page, options)` helper so existing Playwright E2E suites can assert browser security inline inside authenticated journeys.
- Register the `browser` layer (`prodSafe: false` — hard-blocked in `--stage prod`) in `PluginRegistry` and add unit + E2E tests covering vulnerable and hardened pages.

### Out of Scope

- Headless OWASP ZAP adapter (`zap-headless-adapter`, planned as Change 5).
- Active XSS payload injection, DOM fuzzing, or automated interactive login-form crawling.
- Bundling Playwright/Chromium as a mandatory runtime dependency of `sectest`.

## Capabilities

### New Capabilities

- `browser-security-checks`: Inspects web UI pages (via a normalized `BrowserPageSnapshot`, optional Playwright CLI driver, or inline `inspectPlaywrightPage` QA helper) in `test` stage for CSP directives, clickjacking/`nosniff` headers, session cookie flags, and `localStorage`/`sessionStorage` token exposure, with strict TLS, prod-stage blocking, and full secret redaction.

### Modified Capabilities

<!-- None: extends sectest.yaml backward-compatibly and attaches through existing ActiveCheck / PluginRegistry seams without altering archived specs. -->

## Impact

- **Affected modules:**
  - `package.json` (`optionalDependencies` / `peerDependencies` optional entry for `playwright` so API-only users never download browsers).
  - `src/config/schema.ts` & `src/engine/types.ts` (optional `browser` config block on contract and `CheckExecutionContext`).
  - `src/checks/browser/` (new module: snapshot types, pure inspectors, lazy Playwright driver + `inspectPlaywrightPage` helper, `browser.security` active check).
  - `src/engine/runner.ts` & `src/index.ts` (register `BUILT_IN_BROWSER_CHECKS`, export `inspectBrowserSnapshot` & `inspectPlaywrightPage`).
  - `tests/` (unit tests for all browser inspectors, mock Playwright `Page` adapter tests, prod-stage refusal, and E2E CLI tests against a local mock web server).
  - `README.md` (Layer 6 / `browser` pack usage for both CLI and Playwright QA test suites).
- **Dependencies:** Zero mandatory runtime dependencies; `playwright` is optional and dynamically imported only when the `browser` layer runs via CLI.
