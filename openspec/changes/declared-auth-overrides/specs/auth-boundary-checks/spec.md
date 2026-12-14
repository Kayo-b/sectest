## ADDED Requirements

### Requirement: Contract-declared authentication
The system SHALL accept an optional `declaredAuth` list in `sectest.yaml`. Each entry MUST carry a `reason` and exactly one operation selector (`operationId`, `method` with `path`, or `pathPrefix`) and a scheme (`api-key` with `header`, `bearer`, or `basic`). The system SHALL treat every matched operation whose spec declares no effective security as protected by the declared scheme.

#### Scenario: Spec without security, gateway enforces an API key
- **GIVEN** `GET /business-profiles` declares no security in OpenAPI and `declaredAuth` maps it to `api-key` header `x-api-key`
- **WHEN** `sectest run --stage test` executes Layer 1
- **THEN** the system probes the operation unauthenticated, with an empty `x-api-key` and with an invalid `x-api-key`, and emits no `auth.undeclared-public-route` finding for it

#### Scenario: Declared-protected operation answers 200 without credentials
- **GIVEN** the same contract
- **WHEN** the target responds `200` to the unauthenticated request
- **THEN** the system emits a `critical` `auth.missing-credential` finding with `authSource: contract`

#### Scenario: Declared entry matches nothing
- **GIVEN** a `declaredAuth` entry with `path: /gone` and no such operation in OpenAPI
- **WHEN** `sectest validate -c sectest.yaml` runs
- **THEN** the system exits with code `2`, names the entry, and sends zero HTTP requests

#### Scenario: Declared entry conflicts with a public route
- **GIVEN** `GET /health` is in `publicRoutes` and also matched by a `declaredAuth` entry
- **WHEN** the contract is validated
- **THEN** the system exits with code `2` and names both entries

#### Scenario: Entry without reason
- **GIVEN** a `declaredAuth` entry with no `reason`
- **WHEN** the contract is validated
- **THEN** the system exits with code `2`

#### Scenario: Prod stage and redaction
- **GIVEN** `--stage prod` and a declared `api-key` scheme
- **WHEN** Layer 1 runs
- **THEN** only read-only operations are probed, TLS verification stays on, and no probe value or credential appears raw in any report format
