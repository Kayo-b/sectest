# browser-security-checks Specification

## Purpose
Inspects web UI pages in test stage—via normalized page snapshots, an optional Playwright CLI driver, or an inline Playwright QA helper—for CSP policy strength, clickjacking and nosniff headers, session cookie flags, and token exposure in browser web storage.

## Requirements

### Requirement: Test-stage-only browser configuration and optional Playwright loading
The system SHALL support an optional `browser` section in `sectest.yaml` (`baseUrl`, `routes`, `storageStatePath`, `sessionCookiePatterns`, `timeoutMs`), refuse to run the `browser` layer when stage is `prod` (exit code `2`, zero browser launches), and dynamically load `playwright` only when the CLI browser driver executes, exiting with code `2` and an install hint if `playwright` is unavailable.

#### Scenario: Browser layer requested on prod fails fast
- **GIVEN** a `sectest.yaml` defining `browser.routes: ["/dashboard"]`
- **WHEN** `sectest run -c sectest.yaml --stage prod --layers browser` executes
- **THEN** the system exits with code `2` (`STAGE_CHECK_NOT_ALLOWED`) without launching a browser or sending requests

#### Scenario: Missing Playwright dependency fails cleanly when CLI browser check runs
- **GIVEN** `playwright` is not installed in the environment
- **WHEN** `sectest run -c sectest.yaml --stage test --layers browser` executes
- **THEN** the system exits with code `2` (`BROWSER_DRIVER_MISSING`) with instructions to install Playwright, while API layers (`auth`, `authz`, `input`) remain unaffected

### Requirement: Content Security Policy and document security header checks
For each page snapshot, the system SHALL inspect document headers and emit `medium` (`browser.csp-missing`) when `Content-Security-Policy` is absent, `medium` (`browser.csp-unsafe-directive`) on `'unsafe-inline'`, `'unsafe-eval'`, or `*` in `script-src`/`default-src`, `medium` (`browser.clickjacking-unprotected`) when both `X-Frame-Options` and CSP `frame-ancestors` are missing, and `low` (`browser.missing-nosniff`) when `X-Content-Type-Options: nosniff` is absent.

#### Scenario: Page missing CSP and clickjacking protection
- **GIVEN** a web page response for `/dashboard` omitting `Content-Security-Policy`, `X-Frame-Options`, and `X-Content-Type-Options`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** the system emits `browser.csp-missing`, `browser.clickjacking-unprotected`, and `browser.missing-nosniff`

#### Scenario: Page with unsafe CSP script-src directive
- **GIVEN** a response with `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** the system emits `medium` finding `browser.csp-unsafe-directive` identifying `'unsafe-inline'`

#### Scenario: Hardened document headers pass
- **GIVEN** a response with `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** no CSP, clickjacking, or nosniff findings are emitted

### Requirement: Session cookie attribute hygiene
For every cookie matching session/auth patterns or `browser.sessionCookiePatterns`, the system SHALL emit `high` (`browser.cookie-missing-httponly`, excluding CSRF cookies) when `httpOnly` is false, `high` (`browser.cookie-missing-secure`) when `secure` is false on `https://`, and `medium` (`browser.cookie-weak-samesite`) on `SameSite=None` without `secure`, never echoing raw cookie values.

#### Scenario: Session cookie missing HttpOnly and Secure on HTTPS origin
- **GIVEN** an `https://app.example.com/dashboard` snapshot with cookie `session_id=raw-secret-cookie` having `httpOnly: false, secure: false`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** the system emits `browser.cookie-missing-httponly` and `browser.cookie-missing-secure` naming `session_id` and never containing `raw-secret-cookie`

#### Scenario: Hardened session cookie passes
- **GIVEN** an `https://app.example.com/dashboard` snapshot with cookie `session_id` having `httpOnly: true, secure: true, sameSite: 'Lax'`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** no cookie hygiene findings are emitted

### Requirement: Browser web-storage token exposure detection
The system SHALL inspect `localStorage` and `sessionStorage` entries for JWTs, `Bearer` strings, or high-confidence auth/token/secret key names holding non-empty values and MUST emit a `high` finding (`browser.token-in-web-storage`) naming the storage type and key while replacing every stored value with `[REDACTED]`.

#### Scenario: JWT stored in localStorage
- **GIVEN** a page snapshot where `localStorage` contains `auth_token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123456"`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** the system emits `high` finding `browser.token-in-web-storage` referencing `localStorage` and `auth_token`, with the raw JWT replaced by `[REDACTED]`

#### Scenario: Benign UI preference in localStorage passes
- **GIVEN** a page snapshot where `localStorage` contains only `theme: "dark"` and `sidebar_collapsed: "true"`
- **WHEN** the browser inspector evaluates the snapshot
- **THEN** no `browser.token-in-web-storage` finding is emitted

### Requirement: Inline Playwright QA helper seam
The system SHALL export a programmatic helper (`inspectPlaywrightPage`) accepting any Playwright-compatible `Page` object so existing Playwright E2E suites can run the same browser security checks inline during authenticated tests and receive normalized `sectest` findings.

#### Scenario: Playwright E2E test calls inline helper
- **GIVEN** a Playwright-compatible page object exposing `url()`, `context().cookies()`, and `evaluate(...)` plus captured document response headers
- **WHEN** a test invokes `inspectPlaywrightPage(page, { responseHeaders })`
- **THEN** it returns normalized `Finding[]` with deterministic fingerprints and redacted evidence without launching a new browser
