# authz-matrix-checks Specification

## Purpose
Evaluates product-team-owned Role x Tenant authorization rules in test stage to detect horizontal cross-tenant access (BOLA/IDOR), vertical privilege escalation (BFLA), cross-tenant data leakage in denied responses, broken allow-persona tokens, and unmapped protected OpenAPI operations.

## Requirements

### Requirement: Test-stage-only authorization matrix contract validation
The system SHALL parse an optional `authz` section in `sectest.yaml` (`tenants`, `rules`, and `reportUnmappedOperations`), fail fast with exit code `2` if any rule references an undefined persona, tenant, or OpenAPI operation, and refuse to run the `authz` layer when stage is `prod`.

#### Scenario: Authz layer explicitly requested on prod fails fast
- **GIVEN** a valid `sectest.yaml` defining `personas` and `authz.rules`
- **WHEN** `sectest run -c sectest.yaml --stage prod --layers authz` executes
- **THEN** the system exits with code `2` (`STAGE_CHECK_NOT_ALLOWED`) and sends zero HTTP requests

#### Scenario: Rule references undefined persona or tenant
- **GIVEN** an `authz.rules` entry referencing `persona: ghost_user` not declared in `personas`
- **WHEN** `sectest validate` or `sectest run` loads the contract
- **THEN** the system exits with code `2` naming the invalid reference before sending any HTTP requests

### Requirement: Horizontal cross-tenant isolation (BOLA / IDOR) enforcement
For each `cross-tenant` `deny` assertion (default classification), the system SHALL probe the target operation authenticated as the denied persona using `targetTenant` parameters and MUST emit `critical` (`authz.cross-tenant-access`) on `2xx`, `high` (`authz.error-on-denied-access`) on `5xx`, or `medium` (`authz.unexpected-deny-status`) outside `expectStatus` (default `[403, 404]`), with credentials redacted.

#### Scenario: Tenant B admin reads Tenant A users (fail-open BOLA/IDOR)
- **GIVEN** an `authz` rule for `GET /v1/accounts/{accountId}/users` with `targetTenant: tenantA` denying `tenantB_admin` (`classification: cross-tenant`)
- **WHEN** the target responds `200 OK` to `tenantB_admin`
- **THEN** the system emits a `critical` finding (`authz.cross-tenant-access`) with `persona: tenantB_admin`, `targetTenant: tenantA`, redacted request headers, and a stable fingerprint unique to `(ruleId, method, path, persona, targetTenant)`

#### Scenario: Cross-tenant request properly rejected with 403 or 404
- **GIVEN** the same cross-tenant `deny` rule
- **WHEN** the target responds `403 Forbidden` or `404 Not Found` without leaking `targetTenant` markers
- **THEN** no `authz.cross-tenant-access` finding is emitted

### Requirement: Vertical privilege escalation (BFLA) enforcement
For each `deny` assertion with `classification: privilege-escalation`, the system SHALL send the request authenticated as the lower-privilege persona and MUST emit a `critical` finding (`authz.privilege-escalation`) if the target responds with `2xx`, a `high` finding (`authz.error-on-denied-access`) on `5xx`, or a `medium` finding (`authz.unexpected-deny-status`) on statuses outside `expectStatus` (default: `[403]`).

#### Scenario: Regular member invokes admin delete endpoint (fail-open BFLA)
- **GIVEN** an `authz` rule for `DELETE /v1/accounts/{accountId}/users/{userId}` denying `tenantA_member` (`classification: privilege-escalation`)
- **WHEN** the target responds `200` or `204` to `tenantA_member`
- **THEN** the system emits a `critical` finding (`authz.privilege-escalation`) with redacted credentials

#### Scenario: Regular member is blocked with 403
- **GIVEN** the same privilege-escalation rule
- **WHEN** the target responds `403 Forbidden`
- **THEN** no `authz.privilege-escalation` finding is emitted

### Requirement: Cross-tenant data leakage check on denied responses
When a `targetTenant` defines `forbiddenLeakMarkers`, the system SHALL inspect response bodies of denied cross-tenant probes and MUST emit a `high` finding (`authz.cross-tenant-data-leak`) if any marker appears in the response even when the HTTP status is `403` or `404`.

#### Scenario: 403 error message echoes another tenant's email or internal ID
- **GIVEN** `tenants.tenantA.forbiddenLeakMarkers` includes `alice@tenant-a.example`
- **WHEN** `tenantB_admin` receives `403` containing `"User alice@tenant-a.example belongs to another org"`
- **THEN** the system emits a `high` finding (`authz.cross-tenant-data-leak`) flagging the leaked marker category without echoing raw auth headers

### Requirement: Allow-persona sanity verification
For each persona listed in a rule's `allow` list (unless `verifyAllow: false` is set on the rule), the system SHALL send an authenticated request as that persona and MUST emit a `medium` finding (`authz.allowed-persona-denied`) if the target responds `401` or `403`, preventing expired or misconfigured test tokens from masking broken deny assertions.

#### Scenario: Expired admin token returns 401 on allowed operation
- **GIVEN** an `authz` rule allowing `tenantA_admin` on `GET /v1/accounts/{accountId}/users`
- **WHEN** `tenantA_admin` receives `401 Unauthorized`
- **THEN** the system emits a `medium` finding (`authz.allowed-persona-denied`) alerting that the allowed persona could not authenticate/authorize

#### Scenario: Allowed admin accesses own tenant resource
- **GIVEN** the same rule and a valid `tenantA_admin` token
- **WHEN** the target responds `200 OK`
- **THEN** no `authz.allowed-persona-denied` finding is emitted

### Requirement: Unmapped protected operation coverage reporting
When the `authz` layer runs in `test` stage and `authz.reportUnmappedOperations` is not `false`, the system SHALL emit a `low` finding (`authz.unmapped-operation`) for every non-public OpenAPI operation that has no matching entry in `authz.rules`.

#### Scenario: Protected endpoint missing from authz.rules
- **GIVEN** OpenAPI defines protected `GET /v1/billing/invoices` and `authz.rules` does not include it
- **WHEN** `sectest run --stage test --layers authz` executes
- **THEN** the system emits a `low` finding (`authz.unmapped-operation`) for `GET /v1/billing/invoices` so teams see authorization coverage gaps
