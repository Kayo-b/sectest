# har-traffic-capture Specification

## Purpose
Ingests Playwright or browser HAR 1.2 traffic files to run zero-request offline passive security audits, detect undocumented shadow endpoints missing from OpenAPI, and replay authenticated traffic unauthenticated or across personas in test stage.

## Requirements

### Requirement: HAR 1.2 loading, scope filtering, and credential redaction
The system SHALL load HAR 1.2 JSON files configured via `har.file` or CLI `--har <path>`, fail fast with exit code `2` on invalid HAR JSON or unknown `har.replayAsPersonas`, filter entries to `target.baseUrl` origin (or `har.includeHosts`) excluding static assets, and redact all recorded auth headers, cookies, and secret query parameters before emitting any finding or summary.

#### Scenario: Live session tokens in HAR are never leaked into reports
- **GIVEN** a HAR file containing a `GET /v1/orders/42` entry with `Authorization: Bearer live-qa-jwt-123` and `Cookie: sid=live-cookie-999`
- **WHEN** `sectest run --har qa.har` processes the HAR file
- **THEN** neither `live-qa-jwt-123` nor `live-cookie-999` appears in any CLI, JSON, JUnit, or SARIF output

#### Scenario: Out-of-scope hosts and static assets are ignored
- **GIVEN** a HAR file containing requests to `https://cdn.thirdparty.example/app.js`, `https://api.example.com/static/logo.png`, and `https://api.example.com/v1/users`
- **WHEN** the HAR is loaded against `baseUrl: https://api.example.com`
- **THEN** only `https://api.example.com/v1/users` is retained in the in-scope HAR traffic model

### Requirement: Zero-request offline passive audit on HAR responses
When a HAR file is provided, the system SHALL run registered `PassiveInspector`s (`hygiene.stack-trace-leak`, `hygiene.cors-wildcard-credentials`, `hygiene.secret-in-response`) against recorded HAR responses without issuing any live HTTP requests, usable in both `prod` and `test` stages.

#### Scenario: Offline passive audit catches stack trace and wildcard CORS in HAR
- **GIVEN** a HAR file recording a `500` response with a Node stack trace and a `200` response with wildcard CORS plus `Access-Control-Allow-Credentials: true`
- **WHEN** `sectest run --stage prod --layers har --har qa.har` runs
- **THEN** the system emits `hygiene.stack-trace-leak` and `hygiene.cors-wildcard-credentials` while issuing zero live HTTP requests

### Requirement: OpenAPI shadow endpoint detection
When `har.detectShadowEndpoints` is enabled (default `true`), the system SHALL compare in-scope HAR API entries against OpenAPI operations and `publicRoutes`, emitting a `medium` finding (`har.shadow-endpoint`) for any observed `(method, path)` not documented in OpenAPI or explicitly allowlisted.

#### Scenario: Undocumented order endpoint observed in QA HAR is flagged
- **GIVEN** an OpenAPI spec omitting `GET /v1/internal/export` and a HAR recording `GET /v1/internal/export` returning `200`
- **WHEN** `sectest run --har qa.har --layers har` runs
- **THEN** the system emits a `medium` finding (`har.shadow-endpoint`) for `GET /v1/internal/export`

### Requirement: Test-stage-only differential HAR replay
In `test` stage only (never in `prod`), for unique authenticated `2xx` HAR entries (read-only methods by default, bounded by `har.maxReplayRequests`), the system SHALL replay requests with credentials stripped when `har.replayUnauthenticated` is true (`critical` `har.replay-unauthenticated-access` on `2xx`) and authenticated as each `har.replayAsPersonas` persona (`critical` `har.replay-cross-persona-access` on `2xx`).

#### Scenario: Cross-persona HAR replay catches BOLA on real QA resource ID
- **GIVEN** a HAR recorded as Tenant A containing `GET /v1/accounts/11111111-1111-4111-8111-111111111111/users` (`200`) and `har.replayAsPersonas: [tenantB_admin]`
- **WHEN** `sectest run --stage test --layers har --har qa.har` replays the request as `tenantB_admin` and receives `200`
- **THEN** the system emits a `critical` finding (`har.replay-cross-persona-access`) with `persona: tenantB_admin` and redacted credentials

#### Scenario: Prod stage never replays HAR traffic live
- **GIVEN** a contract with `har.replayAsPersonas: [tenantB_admin]`
- **WHEN** `sectest run --stage prod --har qa.har --layers har` runs
- **THEN** offline passive and shadow-endpoint checks run normally, and zero live replay HTTP requests are issued
