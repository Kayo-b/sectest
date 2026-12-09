# Design

## Context

See [proposal.md](./proposal.md) for motivation and `specs/*/spec.md` for normative behavior.

Change 1 already established `PluginRegistry`, `ProbeClient` (centralized `prod` lock, TLS verification, redaction, passive hygiene fan-out), `ActiveCheck` with `prodSafe: boolean`, `CredentialProvider` reserved seam, and baseline/reporter pipelines. Change 2 plugs Layer 2 (`authz`) cleanly into those existing seams.

## Goals / Non-Goals

**Goals:**
- Extend `sectest.yaml` backward-compatibly so existing Change 1 contracts stay 100% valid and a single domain contract works in both `--stage prod` (Layer 1 only, lazy persona resolution) and `--stage test` (Layer 1 + Layer 2).
- Enforce structural secret hygiene: persona schemas accept env var names only, never raw tokens/passwords; all credential exchanges run through strict TLS and redact errors.
- Distinguish multiple persona/tenant failures on the same OpenAPI operation via an optional finding discriminator (`subjectKey`, e.g., `persona:tenantB_admin|target:tenantA`) in fingerprinting, deduplication, and baselining.

**Non-Goals:**
- Browser/OIDC redirect login automation or dynamic Playwright token harvesting (Phase 2 pack).
- Mutating resource creation/teardown orchestration (teams supply existing test-stage resource IDs in `authz.tenants` or inline `pathParams`/`body`).

## Decisions

### 1. Module Boundaries

```text
src/
  auth/
    types.ts           # PersonaConfig union, ResolvedCredentials, CredentialProviderFactory
    providers.ts       # Built-in providers: bearer-env, api-key-env, basic-env,
                       # oauth2-client-credentials, http-login
    resolver.ts        # CredentialResolver (in-memory per-run cache + custom provider lookup)
  checks/
    authz/
      matrix.ts        # authz.matrix check (prodSafe: false) — deny + allow + leak markers
      coverage.ts      # authz.unmapped-operation check (prodSafe: false)
      index.ts         # BUILT_IN_AUTHZ_CHECKS
```

- **Rationale:** Isolating `src/auth/` from `src/checks/authz/` allows Change 3 (`input-boundary-probes`) and future packs (Playwright/ZAP) to reuse the exact same persona `CredentialResolver` for authenticated probing.

### 2. Lazy Credential Resolution & Per-Run Caching

- Persona credentials are ONLY resolved when a check calls `ctx.credentialResolver.resolve(personaName)` during `test` stage.
- Resolved credentials are cached in a `Map<string, Promise<ResolvedCredentials>>` scoped to a single run (caching the Promise also deduplicates concurrent `Promise.all` calls for the same persona!).
- **Rationale:** Storing `Promise<ResolvedCredentials>` avoids thundering-herd token requests to OAuth2/login endpoints under concurrent probes, and lazy resolution guarantees `--stage prod` never fails when test-stage persona env vars are absent.
- **Alternative considered:** Eagerly resolving all personas during `loadDomainContract`. Rejected because prod CI pipelines must be able to run Layer 1 using the same `sectest.yaml` without possessing test-stage persona credentials.

### 3. Discriminated Fingerprints & Deduplication for Multi-Persona Findings

- Change 1 deduplicated findings by `(ruleId, method, path)` and hashed `(ruleId, method, path)` for fingerprints.
- In Layer 2, the same operation `GET /v1/accounts/{accountId}/users` may fail `authz.cross-tenant-access` for *both* `tenantB_admin` and `tenantB_member` (or against two different `targetTenant` fixtures).
- Add an optional `subjectKey?: string` field on `RawFinding` / `Finding` (omitted by Layer 1 & Passive Hygiene so **Change 1 fingerprints are 100% unchanged!**). For Layer 2 findings, `subjectKey` is `persona=${persona}` (or `persona=${persona}|target=${targetTenant}` when `targetTenant` is set).
- `computeFingerprint` appends `|${subjectKey}` only when `subjectKey` is defined; `deduplicateFindings` includes `subjectKey ?? ''`; `BaselineEntrySchema` gains an optional `persona?: string` filter so teams can suppress one specific persona/operation finding without silencing another persona.
- **Rationale:** Zero breaking change to existing fingerprints while preventing multi-persona findings on the same endpoint from collapsing into one.

### 4. Contract Cross-Reference Validation

- Extend `ContractSchema` with typed `personas` (discriminated union by `type`, plus an explicit `custom` provider escape hatch `{ type: 'custom', provider: string, config?: Record<string, unknown> }` for programmatic/enterprise `CredentialProvider`s) and `authz` (`tenants`, `rules`, `reportUnmappedOperations`).
- Validate referential integrity in `loadDomainContract` + `discoverTargetSurface`:
  - Every persona name in `allow` and `deny[].persona` MUST exist in `personas`.
  - Every `targetTenant` MUST exist in `authz.tenants`.
  - Every rule's `operationId` or `(method, path)` MUST match an operation in the OpenAPI surface (checked when `authz.rules` is non-empty, both in `sectest validate` and `sectest run`).
- **Rationale:** Catching typos in persona names, tenant names, or renamed OpenAPI paths at validation time prevents silent false-positive/false-negative CI runs.

### 5. Request Body & Content-Type for `authz` Probes

- Rules for mutating endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) MAY specify optional `body` (JSON object/string), `query`, and `pathParams` overrides (merged on top of `tenants[targetTenant]` params and OpenAPI sentinels).
- When `body` is a JSON object, `ProbeClient` sends `JSON.stringify(body)` with `Content-Type: application/json` unless overridden by rule headers.
- Note: `deny` probes run BEFORE `allow` probes on mutating rules (especially `DELETE`!), so an `allow` `DELETE` doesn't delete the test fixture before `deny` personas are tested against it!
- **Rationale:** Running `deny` assertions first prevents self-inflicted `404` false-passes on destructive endpoints when `verifyAllow` is enabled.

### 6. Custom `http-login` & `oauth2-client-credentials` Security

- `oauth2-client-credentials` sends `application/x-www-form-urlencoded` (`grant_type=client_credentials`, `client_id`, `client_secret`, optional `scope`/`audience`).
- `http-login` builds request JSON from `body` template fields (where secret values reference env vars via `bodyEnv: Record<string, string>` plus non-secret `body: Record<string, unknown>`), extracts token via safe dot-path traversal (`__proto__`/`constructor`/`prototype` segments rejected), and uses Node native `fetch` with strict default TLS and `redirect: 'manual'`.
- On any non-`2xx` or missing token field, throw `SectestError(..., 'CREDENTIAL_RESOLUTION_FAILED', 2)` with response bodies scrubbed through `redactText`.

## Risks / Trade-offs

- **[Risk] Test-stage mutating `allow` rule deletes a shared fixture on first run** → **Mitigation:** Run `deny` assertions before `allow` assertions; support `verifyAllow: false` per rule for destructive endpoints where teams prefer read-only allow checks or CI fixture resets.
- **[Risk] `authz` enabled by default in `--stage test` surprises users with no `authz` section in `sectest.yaml`** → **Mitigation:** When `authz` section is omitted from `sectest.yaml` and `--layers authz` was NOT explicitly requested, the `authz` checks no-op cleanly (zero noise for Layer-1-only contracts). When `--layers authz` IS explicitly requested with no `authz.rules`, emit a clear `CONFIG_INVALID` error (exit code `2`) so CI never reports a false green run.
- **[Risk] Marker strings in `forbiddenLeakMarkers` could match boilerplate text if too short** → **Mitigation:** Schema enforces minimum length `4` chars for `forbiddenLeakMarkers` and reports the matched marker index/rule without echoing raw auth credentials.
