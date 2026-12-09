# stage-guardrails Specification

## Purpose
Enforces execution-stage safety boundaries (`prod` vs `test`) and transport security invariants so post-deploy checks can run against production without mutating state or bypassing TLS verification.

## Requirements

### Requirement: Production stage read-only HTTP method lock
When executing with stage `prod`, the system SHALL only issue HTTP requests for read-only methods (`GET`, `HEAD`, `OPTIONS`) and SHALL skip non-read-only operations (`POST`, `PUT`, `PATCH`, `DELETE`), recording skipped counts in the run summary without treating skipped operations as findings.

#### Scenario: Prod run skips mutating operations
- **GIVEN** an OpenAPI spec containing `GET /users`, `POST /users`, and `DELETE /users/{id}`
- **WHEN** `sectest run -c sectest.yaml --stage prod` executes
- **THEN** the system probes `GET /users`, issues zero HTTP requests to `POST /users` and `DELETE /users/{id}`, and reports 2 skipped operations in the run summary

#### Scenario: Test stage probes mutating operations
- **GIVEN** the same OpenAPI spec
- **WHEN** `sectest run -c sectest.yaml --stage test` executes
- **THEN** the system executes Layer 1 probes against `GET /users`, `POST /users`, and `DELETE /users/{id}`

### Requirement: Stage compatibility enforcement for checks
Every registered check MUST declare whether it is `prod-safe`. When stage is `prod`, the system SHALL refuse to execute any check not marked `prod-safe` and SHALL fail fast with exit code `2` if a user explicitly requests a test-only check or layer against `prod`.

#### Scenario: Explicit test-only layer requested on prod
- **GIVEN** a check pack or layer tagged as test-stage-only
- **WHEN** the user runs `sectest run --stage prod --layers <test-only-layer>`
- **THEN** the system exits with code `2`, explains that the requested layer is not permitted in `prod`, and sends zero HTTP requests

### Requirement: Strict TLS certificate verification
The system SHALL enforce TLS certificate verification on all HTTPS requests by default and SHALL NOT silently ignore invalid, expired, or self-signed certificates.

#### Scenario: Target presents an invalid or self-signed TLS certificate
- **GIVEN** an HTTPS target presenting an untrusted certificate and default settings
- **WHEN** `sectest run` probes the target
- **THEN** the request fails TLS verification and the system reports a transport/TLS failure rather than silently bypassing certificate validation

### Requirement: CLI stage override precedence
The `--stage` CLI flag SHALL override the `stage` field in `sectest.yaml`; if neither is set, the system SHALL default to `prod` (fail-safe read-only default).

#### Scenario: No stage specified in contract or CLI
- **GIVEN** a `sectest.yaml` omitting `stage`
- **WHEN** `sectest run -c sectest.yaml` runs without `--stage`
- **THEN** the system runs in `prod` stage with read-only method enforcement active
