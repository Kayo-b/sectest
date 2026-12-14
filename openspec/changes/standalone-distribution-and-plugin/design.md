# Design

## Context

See [proposal.md](./proposal.md) and the two specs under `specs/`.

## Decisions

### 1. One source, pinned consumers
The standalone repository is the only place engine code changes. A consumer (a QA harness, a CI job, another team) pins a tag or commit. A consumer MUST NOT patch a copy of the engine; fixes go upstream. Reason: a copy goes stale and forks the check semantics, which defeats stable fingerprints and shared baselines.

### 2. The plugin is a thin wrapper
`skills/sectest-run/SKILL.md` calls the CLI and reads its exit codes (`0` clean, `1` findings, `2` configuration or guardrail error). The skill holds no check logic. It resolves the binary in this order: `./node_modules/.bin/sectest`, `${CLAUDE_PLUGIN_ROOT}` build output, then `npx sectest`.

### 3. Scaffold defaults
`sectest init` writes `stage: test` even though the engine default is `prod`. The engine default stays fail-safe for CI runs without a contract stage. The scaffold favours the useful first run, and the skill adds the confirmation step for prod.

### 4. Release flow
Tag `vMAJOR.MINOR.PATCH` after `typecheck`, `build`, `test` and `openspec validate --all --strict` pass. A change to rule IDs or fingerprint inputs is a major or minor bump and is listed in the release notes, because it invalidates baselines.

## Risks

Plugin and CLI versions can drift. The skill prints `sectest --version` first and the plugin manifest records the CLI range it supports.
