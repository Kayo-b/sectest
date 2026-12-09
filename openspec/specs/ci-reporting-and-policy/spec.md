# ci-reporting-and-policy Specification

## Purpose
Normalizes security findings with deterministic fingerprints and redacted evidence, evaluates expiring baseline suppressions and severity gates, enforces CI exit codes, and emits human-readable CLI, JSON, JUnit XML, and SARIF 2.1.0 reports.

## Requirements

### Requirement: Deterministic finding model and evidence redaction
Every finding emitted by the system SHALL contain a stable `ruleId`, `severity` (`critical` | `high` | `medium` | `low` | `info`), `operation` (`method`, `path`, optional `operationId`), `message`, `remediation`, redacted `evidence` (never exposing raw `Authorization`, `Cookie`, `Set-Cookie`, or API key values), and a deterministic `fingerprint` derived from `ruleId`, `method`, and normalized OpenAPI path template.

#### Scenario: Identical vulnerability produces identical fingerprint across runs
- **GIVEN** two separate runs against the same target where `GET /accounts/{accountId}/users` fails `auth.missing-credential`
- **WHEN** findings are generated
- **THEN** both runs emit the exact same `fingerprint` value regardless of timestamps, hostnames, or request IDs

#### Scenario: Sensitive request or response headers are redacted
- **GIVEN** a finding captured from a probe carrying an `Authorization` or `X-Api-Key` header
- **WHEN** the finding is serialized to CLI, JSON, JUnit, or SARIF
- **THEN** the raw credential value is replaced with `[REDACTED]` in all outputs

### Requirement: Expiring baseline suppressions
The system SHALL support suppressing known findings via `baseline` entries in `sectest.yaml` matched by `ruleId` plus `operationId` or `(method, path)`, requiring both `reason` and ISO-8601 `expires` date. Active (unexpired) baseline entries SHALL mark matching findings as `suppressed` (excluded from fail gating); expired entries SHALL NOT suppress findings and SHALL emit a warning.

#### Scenario: Active baseline entry suppresses finding from CI failure
- **GIVEN** a `sectest.yaml` baseline entry for `auth.missing-credential` on `GET /legacy/status` with `expires` in the future
- **WHEN** `GET /legacy/status` triggers `auth.missing-credential`
- **THEN** the finding is recorded with status `suppressed`, does not cause a non-zero exit code, and is included in the summary count of suppressed findings

#### Scenario: Expired baseline entry stops suppressing
- **GIVEN** a baseline entry whose `expires` date is in the past
- **WHEN** the matching finding occurs during `sectest run`
- **THEN** the finding remains active (unsuppressed), triggers normal severity gating, and the run summary warns about the expired baseline entry

### Requirement: Severity gate and deterministic CI exit codes
The system SHALL evaluate active (unsuppressed) findings against `policy.failOn` (default `high`, overridable via `--fail-on`) and SHALL exit with:
- `0` when no active finding meets or exceeds `failOn`
- `1` when one or more active findings meet or exceed `failOn`
- `2` on configuration, OpenAPI parsing, stage-guardrail, or fatal transport errors

#### Scenario: Active finding meets failOn threshold
- **GIVEN** `policy.failOn: high` and an active `critical` finding (`auth.missing-credential`)
- **WHEN** `sectest run` completes
- **THEN** the CLI exits with code `1`

#### Scenario: Only below-threshold findings exist
- **GIVEN** `policy.failOn: high` and only one active `medium` finding (`hygiene.stack-trace-leak`)
- **WHEN** `sectest run` completes
- **THEN** the CLI reports the medium finding and exits with code `0`

### Requirement: Multi-format CI reporters
The system SHALL support `--format` values `cli` (default human-readable summary), `json`, `junit`, and `sarif` (SARIF 2.1.0 compliant JSON), writing to stdout by default or to a file when `--output <path>` is provided.

#### Scenario: SARIF 2.1.0 report output to file
- **GIVEN** a completed run with at least one finding
- **WHEN** invoked with `--format sarif --output results.sarif`
- **THEN** `results.sarif` is written as valid JSON with `version: "2.1.0"`, `runs[0].tool.driver.rules` listing triggered rules, and `runs[0].results` containing each finding's `ruleId`, mapped level (`error`/`warning`/`note`), message, and `partialFingerprints`

#### Scenario: JUnit XML report output
- **GIVEN** a completed run with passing and failing checks
- **WHEN** invoked with `--format junit --output results.xml`
- **THEN** `results.xml` is written as valid JUnit XML with a `<testsuite>` containing `<testcase>` entries for checked operations and `<failure>` elements for active findings
