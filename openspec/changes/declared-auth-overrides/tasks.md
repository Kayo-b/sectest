# Tasks

## 1. Contract and surface

- [x] 1.1 Extend `src/config/schema.ts` and `src/config/loader.ts` with `declaredAuth` (selectors, scheme, mandatory `reason`); verify unit tests cover each selector, the missing `reason`, zero-match and `publicRoutes` overlap rejections.
- [x] 1.2 Add `effectiveAuth` to the surface model in `src/surface/types.ts` and `src/surface/openapi.ts`; verify unit tests show spec security wins and a redundant entry is reported as a warning.

## 2. Checks and reports

- [x] 2.1 Switch `src/checks/auth/*` to `effectiveAuth` for probe headers and for the `undeclared-public-route` decision; verify unit tests cover `api-key`, `bearer` and `basic`.
- [x] 2.2 Add `authSource` to findings and to the JSON, JUnit and SARIF reporters; verify the field is present and fingerprints stay stable for spec-sourced findings.

## 3. Verification

- [x] 3.1 Extend the local mock target with a gateway-style API that enforces an API key without declaring it in its spec, vulnerable and hardened variants; add `tests/e2e-declared-auth.test.ts` including a prod-stage and a redaction scenario.
- [x] 3.2 Document `declaredAuth` in `README.md`; run `npm run typecheck`, `npm run build`, `npm test` and `openspec validate --all --strict`.
