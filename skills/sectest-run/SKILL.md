---
name: sectest-run
description: Validate a sectest domain contract, run security checks, and summarize findings grouped by severity with rule IDs.
---

# sectest-run

Thin CLI wrapper around the standalone `sectest` engine. This skill holds no check logic.

## Binary Resolution

Resolve the `sectest` binary in this exact order:

1. `./node_modules/.bin/sectest`
2. `node "${CLAUDE_PLUGIN_ROOT}/dist/cli/index.js"`
3. `npx sectest`

Run `<sectest> --version` first and print the resolved CLI version before any contract step.

## Contract and Credential Preflight

1. Locate `sectest.yaml` in the current working directory unless an explicit `-c <path>` contract path is provided.
2. Inspect only the environment variable names referenced by the contract (`${VAR}` placeholders, `env`, `usernameEnv`, `passwordEnv`, `clientIdEnv`, `clientSecretEnv`, `bodyEnv`, `apiKeyEnv`).
3. Check whether each referenced variable is set using presence checks only (for example `test -n "${VAR_NAME:-}"`).
4. Never read, print, log, or request credential values.
5. If a variable required by a selected persona or layer is unset, report only the missing variable name, send no authenticated probe, and stop.

## Stage Safety

1. Default to `--stage test` when no stage is specified.
2. Never pass `--stage prod` on autonomous initiative.
3. When a production check or `--stage prod` is requested:
   - State the production read-only method lock (`GET`, `HEAD`, `OPTIONS` only, strict TLS verification enabled, test-only layers refused).
   - Stop and wait for explicit confirmation before running `sectest run --stage prod`.

## Execution Flow

1. Run `<sectest> validate -c <contract>`.
   - Validation sends zero HTTP requests.
   - If exit code is `2`, stop and report the configuration or OpenAPI error.
2. Confirm stage safety rules above.
3. Run `<sectest> run -c <contract> --stage <stage> --format json` (forwarding any requested `--layers`, `--fail-on`, or `--base-url` options).
4. Read the exit code:
   - `0`: clean run; no active findings meet or exceed `failOn`.
   - `1`: active findings meet or exceed `failOn`.
   - `2`: configuration, guardrail, or transport error.
5. Report the CLI version, stage, exit code, and active findings grouped by severity (`critical`, `high`, `medium`, `low`, `info`) with rule ID, method, path, and `authSource` when present.
