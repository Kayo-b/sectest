# credential-providers Specification

## Purpose
Resolves and caches runtime authentication headers or query parameters for named personas from environment variables, OAuth2 client-credentials flows, HTTP login endpoints, or registered custom providers without permitting hardcoded secrets in contracts or leaking credentials in outputs.

## Requirements

### Requirement: Environment-backed persona credential schemas without hardcoded secrets
The system SHALL support `personas` declarations in `sectest.yaml` using typed provider configs (`bearer-env`, `api-key-env`, `basic-env`, `oauth2-client-credentials`, `http-login`) where secret values are referenced strictly by environment variable name (e.g., `env`, `clientSecretEnv`, `passwordEnv`) rather than literal secret fields, and SHALL fail fast with exit code `2` if a referenced environment variable is missing when resolving credentials.

#### Scenario: Bearer token resolved from environment variable
- **GIVEN** a persona `tenantA_admin` with `type: bearer-env` and `env: TENANT_A_TOKEN`
- **WHEN** `TENANT_A_TOKEN` is set in the environment and the persona is resolved
- **THEN** the resolver produces header `Authorization: Bearer <token>` and does not log or echo the raw token value

#### Scenario: API key resolved for header or query placement
- **GIVEN** a persona with `type: api-key-env`, `in: header`, `name: X-Api-Key`, `env: SERVICE_KEY`
- **WHEN** `SERVICE_KEY` is set in the environment and the persona is resolved
- **THEN** the resolver produces header `X-Api-Key: <key>` (or query parameter when `in: query`)

#### Scenario: Missing persona environment variable fails fast
- **GIVEN** a persona referencing `env: MISSING_TOKEN` used by an active `authz` rule in `test` stage
- **WHEN** `MISSING_TOKEN` is unset in the environment
- **THEN** the system exits with code `2`, names the persona and missing variable, and never emits partial or raw credential values

#### Scenario: Persona credentials are not resolved during prod runs
- **GIVEN** a `sectest.yaml` containing `personas` whose env vars are unset in a production deploy environment
- **WHEN** `sectest run -c sectest.yaml --stage prod` executes (running only `prod-safe` checks)
- **THEN** the system does not attempt to resolve persona credentials and completes Layer 1 checks normally

### Requirement: OAuth2 client-credentials and HTTP login token exchange
The system SHALL support exchanging credentials at runtime via `oauth2-client-credentials` (form-encoded `grant_type=client_credentials` POST to `tokenUrl` extracting `access_token`) and `http-login` (JSON POST to `url` extracting a token by dot-path `tokenPath`), enforcing strict TLS certificate verification and failing with exit code `2` with redacted error details on failed authentication.

#### Scenario: OAuth2 client-credentials exchange succeeds and caches token
- **GIVEN** a persona with `type: oauth2-client-credentials` pointing to a token endpoint and valid `clientIdEnv`/`clientSecretEnv`
- **WHEN** multiple `authz` rules resolve that persona during a single run
- **THEN** the token endpoint is called once, the returned `access_token` is cached in memory for the run, and subsequent probes reuse it

#### Scenario: HTTP login exchange extracts nested token by dot-path
- **GIVEN** a persona with `type: http-login` and `tokenPath: data.accessToken`
- **WHEN** the login endpoint responds `200` with `{"data":{"accessToken":"tok-123"}}`
- **THEN** the resolver attaches `Authorization: Bearer tok-123` (or configured `headerName`/`headerPrefix`) and redacts the token in all finding evidence

#### Scenario: Failed token exchange redacts secrets in error output
- **GIVEN** an `oauth2-client-credentials` or `http-login` exchange that fails with HTTP `401` or invalid TLS certificate
- **WHEN** credential resolution aborts with exit code `2`
- **THEN** stderr names the persona and failure reason while never printing client secrets, passwords, or raw response tokens

### Requirement: Pluggable custom credential provider seam
The system SHALL allow programmatic consumers and future packs to register custom `CredentialProvider` implementations by `type` name in the plugin registry so enterprise auth mechanisms can integrate without modifying core.

#### Scenario: Custom credential provider registered programmatically
- **GIVEN** a custom `CredentialProvider` registered for type `vault-oidc`
- **WHEN** a persona invokes `vault-oidc` during `runSectest`
- **THEN** the engine delegates resolution to the registered custom provider and caches its result for the run
