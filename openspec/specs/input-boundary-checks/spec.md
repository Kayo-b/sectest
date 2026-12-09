# input-boundary-checks Specification

## Purpose
Generates bounded, deterministic, OpenAPI-schema-driven input boundary probes in test stage—covering NUL bytes, string length limits, and type confusion—to assert clean 4xx validation and prevent 5xx server crashes or unbounded input acceptance.

## Requirements

### Requirement: Test-stage-only input layer configuration and guardrails
The system SHALL support an optional `input` section in `sectest.yaml` (`persona`, `defaultMaxLength`, `maxProbesPerOperation`, `probes`, `excludeOperations`), validate that `input.persona` exists in `personas` (failing with exit code `2` if unknown), and refuse to run the `input` layer when stage is `prod`.

#### Scenario: Input layer explicitly requested on prod fails fast
- **GIVEN** a valid `sectest.yaml`
- **WHEN** `sectest run -c sectest.yaml --stage prod --layers input` executes
- **THEN** the system exits with code `2` (`STAGE_CHECK_NOT_ALLOWED`) and sends zero HTTP requests

#### Scenario: Unknown input.persona fails contract validation
- **GIVEN** a `sectest.yaml` setting `input.persona: missing_user` not declared in `personas`
- **WHEN** `sectest validate` or `sectest run` loads the contract
- **THEN** the system exits with code `2` naming the unknown persona before sending any HTTP requests

### Requirement: NUL byte boundary probing
When `nul-byte` probes are enabled in `test` stage, the system SHALL inject a NUL byte (`%00` in string path/query parameters and `\u0000` in JSON string requestBody fields) and MUST emit `high` (`input.nul-byte-server-error`) on `5xx` or `medium` (`input.nul-byte-accepted`) on `2xx`, passing on `400`/`422` rejection and redacting all credentials in evidence.

#### Scenario: NUL byte in query parameter triggers 500 server error
- **GIVEN** `GET /v1/search` defines query parameter `q` (`type: string`)
- **WHEN** the target responds `500 Internal Server Error` to `q=probe%00test`
- **THEN** the system emits a `high` finding (`input.nul-byte-server-error`) with parameter location metadata and redacted credentials

#### Scenario: NUL byte in JSON body field cleanly rejected with 400
- **GIVEN** `POST /v1/notes` defines JSON string property `title`
- **WHEN** the target responds `400 Bad Request` or `422 Unprocessable Entity` to `{"title":"probe\u0000test"}`
- **THEN** no NUL-byte finding is emitted

### Requirement: String length boundary probing
When `length-limit` probes are enabled in `test` stage, the system SHALL send a single oversized string per string parameter or JSON string field exceeding OpenAPI `maxLength` (`maxLength + 1`, capped safely) or `input.defaultMaxLength + 1` (default ceiling `16384`) when `maxLength` is omitted, emitting `high` (`input.length-limit-server-error`) on `5xx` or `medium` (`input.length-limit-missing`) on `2xx`.

#### Scenario: Text field with no length limit accepts oversized payload
- **GIVEN** `POST /v1/notes` defines JSON string property `comment` with no `maxLength` and `defaultMaxLength: 16384`
- **WHEN** the target responds `201 Created` to a `16385`-character string
- **THEN** the system emits a `medium` finding (`input.length-limit-missing`) naming field `comment` and the probe length

#### Scenario: Field enforces OpenAPI maxLength with 400 or 413 or 422
- **GIVEN** `POST /v1/notes` defines `title` with `maxLength: 50`
- **WHEN** the target responds `400`, `413`, or `422` to a `51`-character string
- **THEN** no length-limit finding is emitted

### Requirement: Type confusion boundary probing
When `type-confusion` probes are enabled in `test` stage, the system SHALL send deterministic wrong-type values for typed parameters and JSON body fields (e.g., object/array for string, non-numeric string for integer/number, non-boolean string for boolean), emitting `high` (`input.type-confusion-server-error`) on `5xx` or `medium` (`input.type-confusion-accepted`) on `2xx`.

#### Scenario: Non-numeric query parameter causes 500 error
- **GIVEN** `GET /v1/orders/{orderId}` defines integer parameter `orderId`
- **WHEN** the target responds `500` to `orderId=not-an-integer`
- **THEN** the system emits a `high` finding (`input.type-confusion-server-error`)

#### Scenario: Wrong JSON property type rejected with 400 or 422
- **GIVEN** `POST /v1/notes` defines integer property `priority`
- **WHEN** the target responds `400` or `422` to `{"priority":"not-an-integer"}`
- **THEN** no type-confusion finding is emitted

### Requirement: Bounded deterministic probe budget and auth-blocked visibility
The system SHALL cap generated probes per operation to `input.maxProbesPerOperation` (default `12`) in deterministic field order without randomization, authenticate protected operations using `input.persona` when configured, and emit a `low` finding (`input.probe-blocked-by-auth`) if an authenticated probe receives `401` or `403` before reaching validation.

#### Scenario: Probe budget caps requests on wide schemas
- **GIVEN** an operation with 20 JSON body fields and `maxProbesPerOperation: 6`
- **WHEN** the `input` layer probes that operation
- **THEN** the system issues at most 6 deterministic HTTP probes for that operation

#### Scenario: Authenticated input probe rejected by auth middleware
- **GIVEN** `input.persona: member` is configured for protected `POST /v1/notes`
- **WHEN** the target responds `401` or `403` to the probe
- **THEN** the system emits a `low` finding (`input.probe-blocked-by-auth`) with redacted credentials instead of silently reporting clean input validation
