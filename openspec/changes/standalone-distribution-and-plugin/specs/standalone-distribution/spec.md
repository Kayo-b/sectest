## ADDED Requirements

### Requirement: Installable package with a stable CLI
The published package SHALL contain only the built output, the README and the examples, SHALL expose the `sectest` binary, and SHALL report its version through `sectest --version`. The package MUST NOT reference any path outside itself at runtime.

#### Scenario: Run from a clean directory
- **GIVEN** the packed tarball installed in an empty project
- **WHEN** `npx sectest --version` runs
- **THEN** the system prints the `package.json` version and exits with code `0`

#### Scenario: Package contents
- **GIVEN** `npm pack --dry-run`
- **WHEN** the file list is inspected
- **THEN** it contains `dist/`, `README.md` and `examples/`, and contains no `tests/`, `openspec/`, `node_modules/` or `.env*` file

### Requirement: Contract scaffolding
`sectest init` SHALL write a commented `sectest.yaml` and a `.env.example` into the current directory, SHALL default the scaffold to `stage: test`, and SHALL refuse to overwrite an existing file unless `--force` is given. The scaffold MUST reference credentials only by environment variable name.

#### Scenario: Init in an empty directory
- **GIVEN** a directory without `sectest.yaml`
- **WHEN** `sectest init` runs
- **THEN** both files exist, `sectest validate -c sectest.yaml` accepts the scaffold once `target.openapi` points to a file, and the scaffold contains no credential value

#### Scenario: Existing contract
- **GIVEN** a directory with `sectest.yaml`
- **WHEN** `sectest init` runs without `--force`
- **THEN** the system exits with code `2` and leaves the file unchanged

### Requirement: Example contracts stay valid
Every contract under `examples/` SHALL pass `sectest validate` in the repository test suite.

#### Scenario: Example drift
- **GIVEN** a change to the contract schema
- **WHEN** `npm test` runs
- **THEN** a failing example contract fails the suite and names the file
