# surface-discovery Specification

## Purpose
Ingests an OpenAPI 3.x specification and domain security contract (`sectest.yaml`) to produce a normalized, validated target surface of HTTP operations, effective authentication requirements, public-route allowlists, and safe path-parameter values.

## Requirements

### Requirement: Domain contract loading and validation
The system SHALL load a domain security contract from a YAML file (`sectest.yaml`), interpolate `${ENV_VAR}` placeholders from process environment variables, and fail fast with exit code `2` and actionable errors if required fields are missing, invalid, or reference unset environment variables.

#### Scenario: Valid contract with environment variable interpolation
- **GIVEN** a `sectest.yaml` referencing `baseUrl: ${TARGET_BASE_URL}` and an existing OpenAPI 3.x file
- **WHEN** `TARGET_BASE_URL` is set in the environment and `sectest run -c sectest.yaml` starts
- **THEN** the system resolves `baseUrl` to the environment variable value and proceeds to surface discovery

#### Scenario: Missing environment variable in contract
- **GIVEN** a `sectest.yaml` referencing `baseUrl: ${UNSET_URL}`
- **WHEN** `UNSET_URL` is not defined in the environment
- **THEN** the system exits with code `2`, names the missing variable, and sends zero HTTP requests

#### Scenario: Invalid contract schema
- **GIVEN** a `sectest.yaml` with an unsupported `stage` value or malformed `publicRoutes` entry
- **WHEN** the contract is loaded
- **THEN** the system exits with code `2`, reports the schema validation path and reason, and sends zero HTTP requests

### Requirement: OpenAPI 3.x ingestion and security inheritance
The system SHALL parse OpenAPI 3.0 and 3.1 documents (YAML or JSON), dereference local `$ref` definitions, enumerate all path operations, and compute each operation's effective security requirements using OpenAPI inheritance rules (operation-level `security` overrides document-level `security`, and `security: []` explicitly marks an operation as unauthenticated in the spec).

#### Scenario: Operation inherits document-level security scheme
- **GIVEN** an OpenAPI document declaring top-level `security: [{ bearerAuth: [] }]` and `GET /users` with no operation-level `security`
- **WHEN** the surface is built
- **THEN** `GET /users` is classified as protected by `bearerAuth` (`http/bearer`)

#### Scenario: Operation explicitly opts out of security in OpenAPI
- **GIVEN** an OpenAPI document with top-level `security` and `GET /health` declaring `security: []`
- **WHEN** the surface is built
- **THEN** `GET /health` has an empty effective security list so downstream checks can verify whether it is declared in `publicRoutes`

#### Scenario: Document has no global security and operation declares none
- **GIVEN** an OpenAPI document with neither global nor operation-level `security` on `GET /orders`
- **WHEN** the surface is built
- **THEN** `GET /orders` is recorded with no effective security scheme so downstream checks flag it unless explicitly allowlisted in `publicRoutes`

### Requirement: Deterministic path parameter substitution
The system SHALL materialize concrete request URLs for templated OpenAPI paths using configured `pathParams` overrides when present, otherwise deterministic safe sentinel values matching the OpenAPI parameter schema (e.g., a nil/synthetic UUID for `format: uuid`, `0` for integers, `sectest-probe` for strings).

#### Scenario: UUID path parameter without override
- **GIVEN** an OpenAPI path `GET /accounts/{accountId}/users` where `accountId` has `type: string, format: uuid`
- **WHEN** the surface is materialized with no custom `pathParams`
- **THEN** the probe URL uses a deterministic synthetic UUID (such as `00000000-0000-4000-8000-000000000001`)

#### Scenario: Explicit path parameter override
- **GIVEN** a contract setting `pathParams.accountId: "demo-account"`
- **WHEN** the surface is materialized for `GET /accounts/{accountId}/users`
- **THEN** the probe URL resolves to `/accounts/demo-account/users`
