# Proposal

## Why

Gateway-managed APIs often enforce authentication in infrastructure (an API Gateway authorizer, a required API key) that the OpenAPI file does not describe. Three of the first five specs checked while planning a rollout declared no security on any operation (1/1, 1/2 and 15/15 operations without security), although the services are protected at runtime. Layer 1 would report every operation as `auth.undeclared-public-route`, which buries real findings and trains teams to ignore the report.

## What Changes

- Add an optional `declaredAuth` list to `sectest.yaml`. Each entry names operations (by `operationId`, or by `method` and `path`, or by `pathPrefix`), the expected scheme (`api-key` with a header name, `bearer`, or `basic`) and a mandatory `reason`.
- A matched operation is treated as protected: Layer 1 sends the unauthenticated, empty-credential and invalid-credential probes with the declared scheme's header, and `auth.undeclared-public-route` is not raised for it.
- A declared entry that matches no operation, or that matches an operation listed in `publicRoutes`, fails contract validation (exit code `2`).
- Findings for such operations record `authSource: contract`, so a reader can tell the protection was asserted by the contract and not read from the spec.

### Out of Scope

- Reading `x-amazon-apigateway-*` extensions or Terraform to infer auth.
- Changing behaviour for operations whose spec already declares security.
- Any new HTTP probe type.

## Capabilities

### Modified Capabilities
- `auth-boundary-checks`: contract-declared authentication for operations whose spec declares none.

## Impact

`src/config/schema.ts`, `src/surface/openapi.ts`, `src/checks/auth/*`, `README.md`, tests under `tests/`.
