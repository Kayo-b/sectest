# Proposal

## Why

sectest runs only from a local checkout today. Other teams and other agent harnesses cannot install it, start from a working contract, or call it from an agent session without knowing its internals. Embedding it in one QA harness would fork the engine, so the standalone repository stays the single source and every consumer pins a version of it.

## What Changes

- Make the npm package installable and runnable by `npx sectest`: `files` whitelist, version from `package.json`, `sectest --version`, `prepack` build, no dependency on any harness path.
- Add `sectest init` to scaffold a commented `sectest.yaml` and an example `.env.example` listing the environment variable names a contract reads (names only, no values).
- Add `examples/` with two contracts: a spec-driven API with API-key auth (uses `declaredAuth`), and a bearer API with an authz matrix.
- Add a Claude Code plugin manifest (`.claude-plugin/plugin.json`) and one skill, `sectest-run`, that validates a contract, runs it and summarizes findings. The skill defaults to `--stage test`, asks before any `--stage prod` run, and never prints credential values.
- Document the CI recipe (exit codes, SARIF and JUnit upload) and the contract ownership model for consuming teams.
- Tag releases with semver. Consumers pin a tag or commit.

### Out of Scope

- Moving the repository to a company organisation or publishing to a public registry.
- Harness-specific wiring (per-target contracts, ticket artifacts). Consumers own that.
- New check layers.

## Capabilities

### New Capabilities
- `standalone-distribution`: install, version, scaffold and CI usage without a checkout.
- `claude-plugin-packaging`: plugin manifest and run skill for agent harnesses.

## Impact

`package.json`, `src/cli/index.ts`, new `examples/`, `.claude-plugin/`, `skills/sectest-run/`, `README.md`.
