# passive-response-hygiene Specification

## Purpose
Inspects HTTP responses already captured during active checks—without issuing additional network requests—to detect internal error/stack-trace leakage, unsafe CORS configurations, and echoed secrets or sensitive tokens.

## Requirements

### Requirement: Stack trace and internal error leakage detection
For every HTTP response observed during a run, the system SHALL inspect response bodies for common server stack traces and unhandled framework/database error signatures (e.g., Node/JS, Java, Python, Go, SQL exception frames) and MUST emit a `medium` finding (`hygiene.stack-trace-leak`) with redacted, bounded excerpt evidence when matched.

#### Scenario: Unhandled error exposes JavaScript or Java stack trace
- **GIVEN** an API endpoint returns a `500` response containing `at Function.Module._load (/app/server.js:42:10)` or `java.lang.NullPointerException`
- **WHEN** passive response hygiene inspects the response
- **THEN** the system emits a `medium` finding with rule `hygiene.stack-trace-leak` and a bounded, redacted excerpt

#### Scenario: Clean structured error payload
- **GIVEN** an API endpoint returns `401` with `{"error":"unauthorized","requestId":"req-123"}`
- **WHEN** passive response hygiene inspects the response
- **THEN** no `hygiene.stack-trace-leak` finding is emitted

### Requirement: Unsafe CORS wildcard with credentials detection
For every HTTP response observed during a run, the system SHALL emit a `high` finding (`hygiene.cors-wildcard-credentials`) if the response combines `Access-Control-Allow-Origin: *` (or reflected arbitrary origin when an untrusted `Origin` was sent) with `Access-Control-Allow-Credentials: true`.

#### Scenario: Wildcard CORS combined with allow-credentials
- **GIVEN** a response includes `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`
- **WHEN** passive response hygiene inspects the response
- **THEN** the system emits a `high` finding with rule `hygiene.cors-wildcard-credentials`

#### Scenario: Safe CORS headers
- **GIVEN** a response includes `Access-Control-Allow-Origin: https://app.example.com` and `Access-Control-Allow-Credentials: true`
- **WHEN** passive response hygiene inspects the response
- **THEN** no `hygiene.cors-wildcard-credentials` finding is emitted

### Requirement: Secret and token leakage detection in responses
For every HTTP response observed during a run, the system SHALL scan response headers and bodies for high-confidence secret patterns (e.g., JWTs returned on unauthenticated `4xx`/`5xx` or unexpected endpoints, private key blocks, AWS access key prefixes) and MUST emit a `high` finding (`hygiene.secret-in-response`) while redacting the matched secret value so raw credentials never appear in any output format.

#### Scenario: Unauthenticated response leaks an AWS key or private key block
- **GIVEN** an observed HTTP response body contains `-----BEGIN PRIVATE KEY-----` or an `AKIA...` access key pattern
- **WHEN** passive response hygiene inspects the response
- **THEN** the system emits a `high` finding with rule `hygiene.secret-in-response` and replaces the matched secret in evidence with a redacted placeholder
