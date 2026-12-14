# Tasks

## 1. Package

- [x] 1.1 Set `files`, `prepack` and the version source in `package.json`; add `sectest --version` in `src/cli/index.ts`; verify `npm pack --dry-run` lists only `dist/`, `README.md` and `examples/`.
- [x] 1.2 Add `sectest init` (`--force`, scaffold templates under `src/cli/templates/`); verify unit tests cover empty directory, existing file and no credential value in the scaffold.

## 2. Examples and docs

- [x] 2.1 Add `examples/api-key-gateway/` and `examples/bearer-authz-matrix/` contracts; add a test that validates every example; depends on the `declared-auth-overrides` change for the first.
- [x] 2.2 Extend `README.md` with install, init, CI recipe (exit codes, SARIF, JUnit) and the contract ownership model.

## 3. Plugin

- [x] 3.1 Add `.claude-plugin/plugin.json` and `skills/sectest-run/SKILL.md` with the stage confirmation and no-credential rules; verify with a scripted dry run that a `--stage prod` request stops for confirmation.

## 4. Verification

- [x] 4.1 Install the packed tarball in an empty scratch project and run `init`, `validate` and `run` against the local mock target; run `npm run typecheck`, `npm test` and `openspec validate --all --strict`.
