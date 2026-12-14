# Design

## Context

See [proposal.md](./proposal.md) and [auth-boundary-checks/spec.md](./specs/auth-boundary-checks/spec.md).

## Decisions

### 1. Resolve declared auth while building the surface
`src/surface/openapi.ts` applies `declaredAuth` after spec inheritance is resolved. Each `Operation` gains `effectiveAuth: { source: 'spec' | 'contract', schemes: [...] }`. Checks read `effectiveAuth` only, never the raw spec security block, so one code path serves both sources.

### 2. Strict matching
Selectors match by exact `operationId`, exact `method` plus `path` template, or `pathPrefix` on path segment boundaries. An entry that matches zero operations, or overlaps `publicRoutes`, is a contract error. This keeps the declaration from drifting away from the spec silently.

### 3. Spec wins when it declares security
If the spec already declares security for a matched operation, the spec value is used and the entry is reported as `redundant` in `validate` output (a warning, exit `0`).

### 4. Probe headers
The empty and invalid credential probes take the header name and scheme from `effectiveAuth`. The `api-key` scheme MUST carry the header name, because the spec cannot supply it.

## Risks

A contract can claim protection that does not exist. The unauthenticated probe is the control: a declared-protected operation that answers `2xx` is a `critical` finding.
