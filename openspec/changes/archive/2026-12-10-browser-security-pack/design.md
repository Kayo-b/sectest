# Design

## Context

See [proposal.md](./proposal.md) for motivation and [browser-security-checks/spec.md](./specs/browser-security-checks/spec.md) for normative requirements.

`sectest` currently ships zero-browser API security checks (`auth`, `authz`, `input`, `hygiene`). Keeping browser inspection decoupled behind a pure `BrowserPageSnapshot` boundary lets:
1. Core unit tests run in milliseconds with zero browser binaries.
2. Existing Playwright QA suites run inline checks on their already-authenticated `Page` objects (`inspectPlaywrightPage`).
3. CLI users run `sectest run --stage test --layers browser` when `playwright` is installed, with strict TLS (`ignoreHTTPSErrors: false`).

## Goals / Non-Goals

**Goals:**
- Separate pure inspection (`BrowserPageSnapshot -> RawFinding[]`) from Playwright browser lifecycle (`BrowserDriver` interface).
- Keep `playwright` strictly optional (dynamic `import('playwright')`, never imported at module top-level).
- Reuse `sectest`'s existing `Finding`, `subjectKey`-discriminated fingerprinting, expiring baseline, redaction, and CLI/JSON/JUnit/SARIF reporting pipelines seamlessly.

**Non-Goals:**
- Driving arbitrary login forms or MFA flows inside the CLI browser runner (CLI accepts optional Playwright `storageStatePath` JSON produced by QA auth setup; interactive journeys use `inspectPlaywrightPage` directly inside Playwright tests).
- Running static JavaScript/DOM AST analysis or XSS payload injection.

## Decisions

### 1. Module Boundaries (`src/checks/browser/`)

```text
src/checks/browser/
  types.ts              # BrowserPageSnapshot, BrowserCookie, StorageEntry, PlaywrightPageLike, BrowserDriver
  inspectors.ts         # Pure functions: inspectCsp, inspectHeaders, inspectCookies, inspectWebStorage, inspectBrowserSnapshot
  playwright-adapter.ts # Lazy dynamic import('playwright') driver + inspectPlaywrightPage(page, opts)
  check.ts              # browserSecurityCheck (ActiveCheck, layer: 'browser', prodSafe: false)
  index.ts              # Exports BUILT_IN_BROWSER_CHECKS, inspectBrowserSnapshot, inspectPlaywrightPage
```

- **Rationale:** Pure snapshot inspectors are trivially testable, deterministic, and reusable across Playwright, Puppeteer, or future browser/HAR capture adapters.

### 2. Minimal Structural `PlaywrightPageLike` Interface (Zero Type-Level Coupling)

- Rather than importing `@playwright/test` types at build time (which would force `playwright` into dependencies), define a minimal structural TypeScript interface `PlaywrightPageLike`:
  - `url(): string`
  - `evaluate<T>(fn: () => T): Promise<T>`
  - `context(): { cookies(urls?: string | string[]): Promise<BrowserCookie[]> }`
- Any real Playwright `Page` satisfies `PlaywrightPageLike` structurally via TypeScript duck typing!
- **Rationale:** Zero dependency bloat and zero Playwright version lock-in across enterprise QA repos.

### 3. Cookie & Web-Storage Heuristics (Low False-Positive Defaults)

- **Cookies:** Match session/auth cookie names via case-insensitive regex `(session|sid|auth|token|jwt|access|refresh|id_token|connect\.sid|jsessionid|phpsessid)` OR user-provided `browser.sessionCookiePatterns`. Explicitly ignore cookies whose name contains `csrf`/`xsrf` for `HttpOnly` (since double-submit CSRF cookies intentionally need JS readability!).
- **Web Storage:** Flag an entry in `localStorage`/`sessionStorage` if:
  - Its **value** matches a JWT (`eyJ...\.eyJ...\....`) or `Bearer <token>` pattern, OR
  - Its **key** matches `(token|jwt|auth|secret|api[_-]?key|session[_-]?id|access[_-]?token|refresh[_-]?token|id[_-]?token)` with a non-empty string value (`length >= 8`, excluding trivial booleans like `"true"`/`"false"`).
- **Redaction:** Raw cookie values and raw storage values are NEVER placed into `Finding.message` or `Finding.evidence`; `evidence.details` stores only `{ storage: 'localStorage', key: 'auth_token', value: '[REDACTED]' }`.

### 4. Opt-In Activation & Injectable Driver for Testing

- Like Layer 3 (`input`), `browserSecurityCheck` (`prodSafe: false`):
  - Is hard-blocked on `--stage prod --layers browser` (`STAGE_CHECK_NOT_ALLOWED`, exit code `2`).
  - Runs in `test` stage when `contract.browser` is present OR `--layers browser` is explicitly requested (if `--layers browser` is requested with no `browser.routes`, fails fast with `CONFIG_INVALID`, exit code `2`).
- `EngineRunOptions` / `RunSectestOptions` accepts an optional `browserDriver?: BrowserDriver` seam so E2E tests can verify full CLI/engine integration deterministically even on machines without Chromium installed (while still supporting real Playwright dynamically when installed!).

## Risks / Trade-offs

- **[Risk] Cookie/storage name heuristics flag a non-sensitive UI flag named `auth_modal_seen`** → **Mitigation:** Exclude short boolean-like values (`true`, `false`, `0`, `1`) and require `length >= 8` for key-name heuristics; teams can also suppress verified exceptions via `baseline` with expiry.
- **[Risk] CSP parsing edge cases (multiple headers, `Content-Security-Policy-Report-Only`, directive casing)** → **Mitigation:** Parse case-insensitively across `;`-separated directives; treat `Content-Security-Policy-Report-Only` as NOT enforcing (still emits `browser.csp-missing` with note that only report-only header was found).
