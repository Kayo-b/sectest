# zap-headless-adapter Specification

## Purpose
Generates OpenAPI-scoped OWASP ZAP Automation Framework plans with runtime-injected persona credentials, executes headless ZAP in test stage via Docker or local binary, and normalizes ZAP alerts into redacted sectest findings.

## Requirements

### Requirement: Test-stage-only ZAP configuration and stage guardrails
The system SHALL support an optional `zap` section in `sectest.yaml` (`mode`, `runner`, `image`, `binaryPath`, `persona`, `timeoutMs`, `maxRuleDurationInMins`, `excludePluginIds`), validate that `zap.persona` exists in `personas` (exit code `2` if unknown), and refuse to run the `external` layer in `prod` stage (exit code `2`, zero processes launched).

#### Scenario: External ZAP layer requested on prod fails fast
- **GIVEN** a valid `sectest.yaml` with a `zap` section
- **WHEN** `sectest run -c sectest.yaml --stage prod --layers external` executes
- **THEN** the system exits with code `2` (`STAGE_CHECK_NOT_ALLOWED`) without invoking Docker, `zap.sh`, or HTTP requests

#### Scenario: Unknown zap.persona fails contract validation
- **GIVEN** a `sectest.yaml` referencing `zap.persona: ghost_persona` not declared in `personas`
- **WHEN** `sectest validate` or `sectest run` loads the contract
- **THEN** the system exits with code `2` naming `ghost_persona` before running any scan

### Requirement: OpenAPI-scoped ZAP Automation Framework plan generation without blind spidering
The system SHALL generate a valid OWASP ZAP Automation Framework YAML plan containing `env.contexts` scoped to `target.baseUrl`, an `openapi` import job pointing at the target specification, a `passiveScan-wait` job, an optional `activeScan` job ONLY when `zap.mode` is `active`, and a `report` job emitting `traditional-json`, and SHALL NEVER include `spider` or `spiderAjax` jobs.

#### Scenario: Default passive mode plan omits activeScan and spider jobs
- **GIVEN** a contract with `zap.mode: passive` (default)
- **WHEN** the ZAP Automation Framework plan is generated
- **THEN** the YAML includes `openapi`, `passiveScan-wait`, and `report` (`traditional-json`) jobs, and omits `activeScan`, `spider`, and `spiderAjax`

#### Scenario: Active mode plan includes bounded activeScan job
- **GIVEN** a contract with `zap.mode: active` and `maxRuleDurationInMins: 2`
- **WHEN** the ZAP Automation Framework plan is generated
- **THEN** the YAML includes an `activeScan` job constrained to `maxRuleDurationInMins: 2` and still omits `spider` and `spiderAjax`

### Requirement: Secret-free plan files with runtime credential injection
When `zap.persona` is configured, the system SHALL resolve persona credentials via `CredentialResolver` and inject authentication into ZAP strictly through runtime process environment variables referenced by placeholder in the plan YAML, ensuring raw tokens or API keys are NEVER written to plan files on disk or echoed in logs.

#### Scenario: Bearer persona token is injected via environment variable placeholder
- **GIVEN** `zap.persona: tenantA_admin` resolving to `Authorization: Bearer secret-live-tok`
- **WHEN** the ZAP plan file is written to the temporary work directory and ZAP is invoked
- **THEN** the YAML file on disk references `${SECTEST_ZAP_AUTH_VALUE}` (never `secret-live-tok`), and `SECTEST_ZAP_AUTH_VALUE` is passed only in the child process environment

### Requirement: ZAP JSON alert normalization, OpenAPI mapping, and redaction
The system SHALL parse ZAP `traditional-json` reports into `sectest` findings with `layer: 'external'`, `ruleId: "zap.<pluginid>"`, mapped severity (`3 -> high`, `2 -> medium`, `1 -> low`, `0 -> info`), URL matched to the nearest OpenAPI path template for deterministic fingerprints, `excludePluginIds` filtered out, and all secrets/credentials redacted from evidence.

#### Scenario: ZAP alert maps to OpenAPI template and integrates with baseline and SARIF
- **GIVEN** a ZAP JSON report with `pluginid: "10038"`, `riskcode: "2"`, and instance URL `https://staging.example.com/v1/accounts/11111111-1111-4111-8111-111111111111/users`
- **WHEN** the ZAP parser normalizes the report against the OpenAPI surface
- **THEN** the emitted finding has `ruleId: "zap.10038"`, `severity: "medium"`, operation path `/v1/accounts/{accountId}/users`, redacted evidence, and participates in `sectest` baselining and SARIF/JUnit output

#### Scenario: Excluded plugin IDs are omitted
- **GIVEN** `zap.excludePluginIds: ["10027"]` and a ZAP report containing plugin `10027` and plugin `10038`
- **WHEN** the ZAP parser normalizes the report
- **THEN** plugin `10027` is excluded and only plugin `10038` is emitted

### Requirement: Headless executor error handling and temp workspace cleanup
The system SHALL execute ZAP via `docker` (`zap.runner: docker`) or local `zap.sh` (`zap.runner: local`) inside an isolated temporary work directory that is always deleted after the run, and SHALL exit with code `2` (`ZAP_RUNNER_UNAVAILABLE` or `ZAP_EXECUTION_FAILED`) with actionable redacted diagnostics if Docker/`zap.sh` is missing or fails to produce a report.

#### Scenario: Missing Docker or local ZAP binary fails cleanly
- **GIVEN** `zap.runner: local` pointing to a non-existent `binaryPath`
- **WHEN** `sectest run --stage test --layers external` executes
- **THEN** the system exits with code `2` (`ZAP_RUNNER_UNAVAILABLE`), cleans up the temporary work directory, and reports an actionable install hint without leaking credentials
