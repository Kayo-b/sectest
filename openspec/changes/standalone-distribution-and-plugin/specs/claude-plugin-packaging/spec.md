## ADDED Requirements

### Requirement: Plugin manifest and run skill
The repository SHALL provide `.claude-plugin/plugin.json` and a `sectest-run` skill. The skill SHALL locate `sectest.yaml` in the working directory, run `sectest validate`, then `sectest run`, and report findings by severity with rule IDs.

#### Scenario: Skill run on a valid contract
- **GIVEN** a working directory with a valid `sectest.yaml`
- **WHEN** the skill is invoked without arguments
- **THEN** it runs validate, then a `--stage test` run, and reports the exit code and findings grouped by severity

### Requirement: Stage safety in the skill
The skill SHALL default to `--stage test`. It MUST ask the user for explicit confirmation before any run with `--stage prod`, and MUST NOT pass `--stage prod` on its own initiative.

#### Scenario: Prod requested
- **GIVEN** the user asks for a production check
- **WHEN** the skill prepares the command
- **THEN** it states the read-only method lock and waits for confirmation before running

### Requirement: No credential exposure
The skill MUST NOT read, print or request credential values. It SHALL name only the environment variables a contract reads and SHALL report which are unset.

#### Scenario: Missing credential variable
- **GIVEN** a persona whose environment variable is unset
- **WHEN** the skill runs
- **THEN** it reports the variable name as missing, sends no authenticated probe, and shows no secret in its output
