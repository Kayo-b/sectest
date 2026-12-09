# auth-boundary-checks Specification

## Purpose
Verifies runtime authentication presence and gateway/authorizer wiring on every API operation by testing unauthenticated requests, empty credentials, malformed credentials, and undeclared public routes against expected `401`/`403` enforcement.

## Requirements

### Requirement: Unauthenticated access rejection on protected operations
For every operation not listed in `publicRoutes`, the system SHALL send a request with no authentication headers, cookies, or auth query parameters (without following redirects) and SHALL enforce `401`/`403` rejection: emitting `critical` (`auth.missing-credential`) on `2xx`, `high` (`auth.error-on-unauthenticated`) on `5xx`, and `medium` (`auth.unexpected-unauthenticated-status`) on other non-`401`/`403` responses (such as `3xx` or `404`).

#### Scenario: Silently disabled gateway authorizer returns 200 without credentials
- **GIVEN** `GET /v1/accounts` is declared protected in OpenAPI and not in `publicRoutes`
- **WHEN** the target responds `200 OK` to an unauthenticated request
- **THEN** the system emits a `critical` finding with rule `auth.missing-credential`, operation metadata, observed status `200`, and remediation guidance

#### Scenario: Protected endpoint enforces authentication
- **GIVEN** `GET /v1/accounts` is not in `publicRoutes`
- **WHEN** the target responds `401 Unauthorized` or `403 Forbidden` to an unauthenticated request
- **THEN** the system records a pass for `auth.missing-credential`

#### Scenario: Unauthenticated request triggers server error
- **GIVEN** `GET /v1/accounts` is not in `publicRoutes`
- **WHEN** the target responds `500 Internal Server Error` to an unauthenticated request
- **THEN** the system emits a `high` finding (`auth.error-on-unauthenticated`) flagging broken auth middleware error handling

#### Scenario: Unauthenticated request redirects to login page or returns 404
- **GIVEN** `GET /v1/accounts` is not in `publicRoutes`
- **WHEN** the target responds `302 Found` or `404 Not Found` to an unauthenticated request
- **THEN** the system does not follow the redirect and emits a `medium` finding (`auth.unexpected-unauthenticated-status`) recording the observed status code

### Requirement: Empty and whitespace credential rejection
For every protected operation whose OpenAPI `securitySchemes` include `http` (`bearer` or `basic`) or `apiKey` (header or query), the system SHALL send requests carrying empty and whitespace-only credentials matching those schemes and MUST emit a `critical` finding (`auth.empty-credential-accepted`) if the target responds with any `2xx` status code.

#### Scenario: Endpoint accepts an empty API key header
- **GIVEN** `GET /v1/internal-health` declares an `apiKey` header `X-Api-Key` and is not in `publicRoutes`
- **WHEN** the target responds `200 OK` to `X-Api-Key: ""` or `X-Api-Key: "   "`
- **THEN** the system emits a `critical` finding with rule `auth.empty-credential-accepted`

#### Scenario: Endpoint accepts an empty Bearer header
- **GIVEN** `GET /v1/users` declares `http/bearer` security and is not in `publicRoutes`
- **WHEN** the target responds `200 OK` to `Authorization: Bearer `
- **THEN** the system emits a `critical` finding with rule `auth.empty-credential-accepted`

#### Scenario: Endpoint rejects empty credentials with 401 or 403
- **GIVEN** `GET /v1/users` declares `http/bearer` security
- **WHEN** the target responds `401` or `403` to empty and whitespace credentials
- **THEN** the system records a pass for `auth.empty-credential-accepted`

### Requirement: Malformed and invalid credential rejection
For every protected operation, the system SHALL send a syntactically plausible but invalid credential matching each declared scheme (e.g., an invalid JWT structure for `http/bearer`, a non-existent dummy key for `apiKey`) and MUST emit a `critical` finding (`auth.invalid-credential-accepted`) if the target responds with a `2xx` status code, while never printing raw header values unredacted in findings.

#### Scenario: Fail-open authorizer accepts malformed bearer token
- **GIVEN** `GET /v1/users` declares `http/bearer` security and is not in `publicRoutes`
- **WHEN** the target responds `200 OK` to a syntactically invalid dummy bearer token
- **THEN** the system emits a `critical` finding with rule `auth.invalid-credential-accepted` and redacted credential evidence

#### Scenario: Authorizer rejects invalid token
- **GIVEN** `GET /v1/users` declares `http/bearer` security
- **WHEN** the target responds `401` or `403` to the dummy bearer token
- **THEN** the system records a pass for `auth.invalid-credential-accepted`

### Requirement: Undeclared public route detection
The system SHALL flag any OpenAPI operation that has no effective OpenAPI `security` requirement and is NOT explicitly allowlisted in `sectest.yaml` `publicRoutes` with a `high` finding (`auth.undeclared-public-route`), even before or alongside runtime probing, and SHALL respect explicitly declared `publicRoutes` (requiring a non-empty `reason`).

#### Scenario: Unauthenticated endpoint omitted from publicRoutes
- **GIVEN** OpenAPI defines `GET /v1/orders/{id}` with no effective `security` and `sectest.yaml` does not list `GET /v1/orders/{id}` in `publicRoutes`
- **WHEN** `sectest run` executes
- **THEN** the system emits a `high` finding (`auth.undeclared-public-route`) and still probes the endpoint unauthenticated (reporting `critical` `auth.missing-credential` if it returns `2xx`)

#### Scenario: Explicitly declared public health endpoint
- **GIVEN** `sectest.yaml` lists `GET /health` in `publicRoutes` with `reason: "Load balancer liveness probe"`
- **WHEN** `sectest run` executes
- **THEN** the system does not emit `auth.undeclared-public-route` or `auth.missing-credential` for `GET /health`, while still allowing passive response hygiene checks if probed
